/**
 * Resolves the authenticated caller's Cloudflare Access groups by
 * fetching the account's group list from Cloudflare's API and
 * evaluating each group's `include` rules against the verified
 * caller email (extracted from the Cf-Access-Jwt-Assertion JWT).
 *
 * Why this and not /cdn-cgi/access/get-identity: Cloudflare's
 * get-identity endpoint does not include a `groups` field for
 * accounts authenticating via personal OIDC IdPs (e.g., gmail via
 * Google sign-in). Confirmed via diagnostic probes from both the
 * team domain and the application origin, server-side and direct-
 * from-browser. The Access Groups API IS authoritative for
 * memberships, so we query it directly.
 *
 * Why we read email from the JWT and not the Cf-Access-Authenticated-
 * User-Email header: Cloudflare doesn't send that header for the same
 * auth path. The email IS in the verified JWT payload, which the
 * middleware already verified — so decoding (without re-verifying)
 * here is safe.
 *
 * Trust model:
 *   - The Cf-Access-Jwt-Assertion header is decoded with `jose.decodeJwt`,
 *     NOT re-verified. Verification is the middleware's job; if a request
 *     reached this code, the middleware would have 403'd anything invalid.
 *   - The Cloudflare API token is read from env and only sent to
 *     `api.cloudflare.com` in the Authorization header. Never echoed.
 *
 * Fail-closed semantics: any failure path (missing JWT, missing token,
 * API errors, malformed response) returns an empty groups array.
 * Callers should treat empty as "not a member of any group" — which
 * means denial under hasGroup().
 */

import { decodeJwt } from 'jose';
import type { IdentityCtx, IdentityEnv } from './types';

const PER_USER_CACHE_TTL_SECONDS = 300;
const GROUP_LIST_CACHE_TTL_SECONDS = 300;
const CACHE_KEY_VERSION = 'v4';

interface AccessGroup {
  id: string;
  name: string;
  include?: Array<Record<string, unknown>>;
}

/**
 * Returns the verified user's Access group names. Empty on missing
 * JWT or any failure path (fail-closed).
 */
export async function userGroups(ctx: IdentityCtx): Promise<string[]> {
  const email = extractEmailFromJwt(ctx.request);
  if (!email) return [];

  const sessionKey = `groups:${CACHE_KEY_VERSION}:${await sha256(email)}`;
  const cached = (await ctx.env.GROUPS_CACHE.get(sessionKey, 'json')) as
    | string[]
    | null;
  if (cached) return cached;

  const groups = await fetchAccessGroups(ctx.env);
  const matching = groups
    .filter((g) => evaluateIncludeRules(g.include ?? [], email))
    .map((g) => g.name);

  try {
    await ctx.env.GROUPS_CACHE.put(sessionKey, JSON.stringify(matching), {
      expirationTtl: PER_USER_CACHE_TTL_SECONDS,
    });
  } catch {
    // Non-fatal — return matching and let the next request re-evaluate.
  }

  return matching;
}

/**
 * True iff the caller is a member of `group`. Returns false on every
 * failure path so `if (!await hasGroup(ctx, 'principals'))` safely
 * rejects anyone whose identity can't be verified.
 */
export async function hasGroup(ctx: IdentityCtx, group: string): Promise<boolean> {
  return (await userGroups(ctx)).includes(group);
}

/**
 * Decodes the email out of the Cf-Access-Jwt-Assertion header. Returns
 * null if the header is missing, the JWT is malformed, or the payload
 * has no email claim. Does NOT verify the signature — the middleware
 * already does that before this code runs.
 */
export function extractEmailFromJwt(request: Request): string | null {
  const jwt = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!jwt) return null;
  try {
    const payload = decodeJwt(jwt) as { email?: unknown };
    if (typeof payload.email !== 'string' || payload.email.length === 0) {
      return null;
    }
    return payload.email.toLowerCase();
  } catch {
    return null;
  }
}

const GROUP_LIST_CACHE_KEY = `access-groups-list:${CACHE_KEY_VERSION}`;

/**
 * Fetches all Access groups for the account. Cached in KV for 5 minutes
 * (account-wide cache key — not per user) to keep Cloudflare API spend
 * negligible. Group memberships change infrequently in practice, so a
 * few minutes of staleness is acceptable.
 */
export async function fetchAccessGroups(env: IdentityEnv): Promise<AccessGroup[]> {
  if (!env.CLOUDFLARE_API_TOKEN || !env.CLOUDFLARE_ACCOUNT_ID) return [];

  const cached = (await env.GROUPS_CACHE.get(GROUP_LIST_CACHE_KEY, 'json')) as
    | AccessGroup[]
    | null;
  if (cached) return cached;

  let groups: AccessGroup[];
  try {
    const r = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${env.CLOUDFLARE_ACCOUNT_ID}/access/groups?per_page=100`,
      { headers: { Authorization: `Bearer ${env.CLOUDFLARE_API_TOKEN}` } },
    );
    if (!r.ok) return [];
    const data = (await r.json()) as { result?: AccessGroup[]; success?: boolean };
    if (data.success === false) return [];
    groups = data.result ?? [];
  } catch {
    return [];
  }

  try {
    await env.GROUPS_CACHE.put(GROUP_LIST_CACHE_KEY, JSON.stringify(groups), {
      expirationTtl: GROUP_LIST_CACHE_TTL_SECONDS,
    });
  } catch {
    // Non-fatal.
  }

  return groups;
}

/**
 * Evaluates a group's `include` rules against an email. Returns true
 * iff any rule matches. Handles the rule shapes Cloudflare emits:
 *
 *   - `{ email: { email: "user@example.com" } }`
 *   - `{ email_domain: { domain: "example.com" } }`
 *   - `{ everyone: ... }` — matches any caller
 *
 * Other rule types (group references, IP, service tokens, mTLS, etc.)
 * are not evaluated here. They can't match a user identified solely by
 * email, so skipping them is correct for our auth scheme.
 */
export function evaluateIncludeRules(
  rules: Array<Record<string, unknown>>,
  email: string,
): boolean {
  const emailLower = email.toLowerCase();
  const atIdx = emailLower.indexOf('@');
  const emailDomain = atIdx >= 0 ? emailLower.slice(atIdx + 1) : '';

  for (const rule of rules) {
    if (rule.everyone !== undefined && rule.everyone !== null) {
      return true;
    }
    if (rule.email && typeof rule.email === 'object') {
      const e = (rule.email as { email?: string }).email;
      if (typeof e === 'string' && e.toLowerCase() === emailLower) {
        return true;
      }
    }
    if (rule.email_domain && typeof rule.email_domain === 'object') {
      const d = (rule.email_domain as { domain?: string }).domain;
      if (typeof d === 'string') {
        const target = d.startsWith('@') ? d.slice(1).toLowerCase() : d.toLowerCase();
        if (target && target === emailDomain) {
          return true;
        }
      }
    }
  }
  return false;
}

async function sha256(input: string): Promise<string> {
  const buf = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', buf);
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

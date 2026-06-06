/**
 * Defense-in-depth Cloudflare Access JWT verification, as a Pages
 * middleware.
 *
 * Cloudflare Access is the primary auth layer (gates the application's
 * hostname before any traffic reaches origin). This middleware runs
 * AFTER Access at the Pages Functions layer and cryptographically
 * verifies the Cf-Access-Jwt-Assertion header on every request. If
 * Access is misconfigured, bypassed, or experiences an outage, this
 * fails the request closed with 403.
 *
 * What's verified:
 *   1. JWT signature against Cloudflare's published JWKS for the team
 *   2. `iss` claim matches the Zero Trust team domain
 *   3. `aud` claim matches the Access application's AUD tag
 *   4. JWT not expired (handled by jose)
 *
 * Both ACCESS_TEAM_DOMAIN and ACCESS_APP_AUD must be present on
 * `context.env`. Misconfiguration → 500 (NOT 200) so failures are
 * loud during setup.
 *
 * Usage in a Pages project:
 *
 *   // functions/_middleware.ts
 *   import { jwtVerifyingMiddleware } from '@falkizar/access-middleware';
 *   export const onRequest = jwtVerifyingMiddleware;
 *
 * Per-route public carve-outs (webhooks, health checks, ACME challenges)
 * go into a wrapper:
 *
 *   import { jwtVerifyingMiddleware } from '@falkizar/access-middleware';
 *   const PUBLIC_PATHS = new Set(['/api/webhook/stripe', '/healthz']);
 *   export const onRequest: PagesFunction = async (ctx) => {
 *     const path = new URL(ctx.request.url).pathname;
 *     if (PUBLIC_PATHS.has(path)) return ctx.next();
 *     return jwtVerifyingMiddleware(ctx);
 *   };
 */

import { createRemoteJWKSet, jwtVerify } from 'jose';
import type { MiddlewareEnv } from './types';

// JWKS is cached at module scope so it's shared across requests on the
// same isolate. jose handles automatic refresh and rate-limits per-key
// fetches against the JWKS endpoint.
let cachedJwks: ReturnType<typeof createRemoteJWKSet> | null = null;
let cachedTeamDomain: string | null = null;

function getJwks(teamDomain: string) {
  if (!cachedJwks || cachedTeamDomain !== teamDomain) {
    cachedJwks = createRemoteJWKSet(new URL(`${teamDomain}/cdn-cgi/access/certs`));
    cachedTeamDomain = teamDomain;
  }
  return cachedJwks;
}

/** Test-only: clear the per-isolate JWKS cache. Not part of the public API. */
export function _resetJwksCacheForTesting(): void {
  cachedJwks = null;
  cachedTeamDomain = null;
}

export const jwtVerifyingMiddleware: PagesFunction<MiddlewareEnv> = async (ctx) => {
  const teamDomain = ctx.env.ACCESS_TEAM_DOMAIN;
  const expectedAud = ctx.env.ACCESS_APP_AUD;

  if (!teamDomain || !expectedAud) {
    return reject('server misconfigured', 500);
  }

  // Cloudflare Access injects the JWT as a header on every proxied
  // request, and also as a cookie. Accept either source.
  const jwt =
    ctx.request.headers.get('Cf-Access-Jwt-Assertion') ??
    parseCookie(ctx.request.headers.get('Cookie') ?? '', 'CF_Authorization');

  if (!jwt) {
    return reject('missing JWT');
  }

  try {
    await jwtVerify(jwt, getJwks(teamDomain), {
      issuer: teamDomain,
      audience: expectedAud,
    });
  } catch {
    // Don't surface the underlying error to the client — could leak
    // info about our verification scheme. Generic 403 is sufficient.
    return reject('invalid JWT');
  }

  return ctx.next();
};

function reject(reason: string, status = 403): Response {
  return new Response('Forbidden', {
    status,
    headers: {
      'X-Robots-Tag': 'noindex, nofollow',
      'Cache-Control': 'no-store, max-age=0',
      // Diagnostic — useful when debugging. Reasons are generic; no
      // sensitive content. Strip in production if even this is too much.
      'X-Falkizar-Reject-Reason': reason,
    },
  });
}

function parseCookie(cookieHeader: string, name: string): string | null {
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const k = part.slice(0, eq).trim();
    if (k === name) return part.slice(eq + 1).trim();
  }
  return null;
}

/**
 * Tests for the get-identity helper. Canonical suite — both per-app
 * copies in web-hub and kids-library used to mirror this; after the
 * 1.0.0 extraction they import from here and drop their copies.
 *
 * Coverage:
 *   - rule evaluator: email match, email_domain match, everyone,
 *     non-matching rules, mixed shapes
 *   - userGroups: missing JWT, cache miss/hit, API errors,
 *     non-2xx, malformed response, multiple matching groups
 *   - hasGroup: positive, negative, fail-closed
 *   - extractEmailFromJwt: no header, no email claim, lowercased,
 *     malformed JWT
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  userGroups,
  hasGroup,
  evaluateIncludeRules,
  extractEmailFromJwt,
} from '../src/get-identity';
import type { IdentityCtx } from '../src/types';

interface MockKv {
  get(key: string, type?: 'json' | 'text'): Promise<unknown>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
  _store: Map<string, string>;
  _ttls: Map<string, number | undefined>;
}

function createMockKv(): MockKv {
  const store = new Map<string, string>();
  const ttls = new Map<string, number | undefined>();
  return {
    async get(key, type) {
      const v = store.get(key);
      if (v === undefined) return null;
      return type === 'json' ? JSON.parse(v) : v;
    },
    async put(key, value, opts) {
      store.set(key, value);
      ttls.set(key, opts?.expirationTtl);
    },
    _store: store,
    _ttls: ttls,
  };
}

function fakeJwt(payload: Record<string, unknown>): string {
  const enc = (s: string) => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${enc('{"alg":"RS256","typ":"JWT"}')}.${enc(JSON.stringify(payload))}.sig`;
}

function buildCtx(opts: {
  email?: string;
  noJwt?: boolean;
  kv?: MockKv;
  apiToken?: string;
  accountId?: string;
} = {}): IdentityCtx {
  const headers: Record<string, string> = {};
  if (!opts.noJwt) {
    headers['Cf-Access-Jwt-Assertion'] = fakeJwt({ email: opts.email ?? 'alice@example.com' });
  }
  return {
    request: new Request('https://app.example.com/', { headers }),
    env: {
      ACCESS_TEAM_DOMAIN: 'https://team.cloudflareaccess.com',
      CLOUDFLARE_API_TOKEN: opts.apiToken ?? 'test-token',
      CLOUDFLARE_ACCOUNT_ID: opts.accountId ?? 'test-account-id',
      GROUPS_CACHE: (opts.kv ?? createMockKv()) as unknown as KVNamespace,
    },
  };
}

function groupsApi(
  groups: Array<{ name: string; include?: Array<Record<string, unknown>> }>,
) {
  return new Response(
    JSON.stringify({
      success: true,
      result: groups.map((g, i) => ({ id: `g${i}`, ...g })),
    }),
  );
}

/* ----------------------------- extractEmailFromJwt ----------------------------- */

describe('extractEmailFromJwt', () => {
  it('returns null when no JWT header', () => {
    expect(extractEmailFromJwt(new Request('https://x/'))).toBeNull();
  });

  it('returns null when JWT payload has no email claim', () => {
    const jwt = fakeJwt({ aud: 'x' });
    const r = new Request('https://x/', { headers: { 'Cf-Access-Jwt-Assertion': jwt } });
    expect(extractEmailFromJwt(r)).toBeNull();
  });

  it('returns lowercased email when JWT payload includes it', () => {
    const jwt = fakeJwt({ email: 'Alice@Example.com' });
    const r = new Request('https://x/', { headers: { 'Cf-Access-Jwt-Assertion': jwt } });
    expect(extractEmailFromJwt(r)).toBe('alice@example.com');
  });

  it('returns null when JWT is malformed', () => {
    const r = new Request('https://x/', { headers: { 'Cf-Access-Jwt-Assertion': 'not-a-jwt' } });
    expect(extractEmailFromJwt(r)).toBeNull();
  });
});

/* ----------------------------- evaluateIncludeRules ----------------------------- */

describe('evaluateIncludeRules', () => {
  it('matches an email rule when the email matches case-insensitively', () => {
    expect(evaluateIncludeRules(
      [{ email: { email: 'Alice@Example.com' } }],
      'alice@example.com',
    )).toBe(true);
  });

  it('does not match an email rule for a different email', () => {
    expect(evaluateIncludeRules(
      [{ email: { email: 'bob@example.com' } }],
      'alice@example.com',
    )).toBe(false);
  });

  it('matches an email_domain rule with a bare domain', () => {
    expect(evaluateIncludeRules(
      [{ email_domain: { domain: 'example.com' } }],
      'alice@example.com',
    )).toBe(true);
  });

  it('matches an email_domain rule with a leading @ in the domain', () => {
    expect(evaluateIncludeRules(
      [{ email_domain: { domain: '@example.com' } }],
      'alice@example.com',
    )).toBe(true);
  });

  it('does not match an email_domain rule for a different domain', () => {
    expect(evaluateIncludeRules(
      [{ email_domain: { domain: 'other.com' } }],
      'alice@example.com',
    )).toBe(false);
  });

  it('matches when any rule in the array matches', () => {
    expect(evaluateIncludeRules(
      [
        { email: { email: 'someone-else@example.com' } },
        { email_domain: { domain: 'example.com' } },
      ],
      'alice@example.com',
    )).toBe(true);
  });

  it('matches an "everyone" rule', () => {
    expect(evaluateIncludeRules(
      [{ everyone: {} }],
      'alice@example.com',
    )).toBe(true);
  });

  it('skips non-email rule types without matching', () => {
    expect(evaluateIncludeRules(
      [
        { group: { id: 'abc' } } as Record<string, unknown>,
        { service_token: { token_id: 'xyz' } } as Record<string, unknown>,
      ],
      'alice@example.com',
    )).toBe(false);
  });

  it('returns false on empty rules', () => {
    expect(evaluateIncludeRules([], 'alice@example.com')).toBe(false);
  });
});

/* ----------------------------- userGroups ----------------------------- */

describe('userGroups', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('returns [] when no Cf-Access-Jwt-Assertion header is present', async () => {
    expect(await userGroups(buildCtx({ noJwt: true }))).toEqual([]);
  });

  it('fetches groups from the Cloudflare API on cache miss and filters by include rules', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      groupsApi([
        { name: 'principals', include: [{ email: { email: 'alice@example.com' } }] },
        { name: 'kids', include: [{ email: { email: 'kid@example.com' } }] },
        { name: 'friends', include: [{ email_domain: { domain: 'example.com' } }] },
      ]),
    );
    const result = await userGroups(buildCtx({ email: 'alice@example.com' }));
    expect(result).toEqual(['principals', 'friends']);
    expect(fetchSpy).toHaveBeenCalledOnce();
    const [url, init] = fetchSpy.mock.calls[0];
    expect(String(url)).toContain('/access/groups');
    const headers = (init as RequestInit | undefined)?.headers as Record<string, string>;
    expect(headers.Authorization).toBe('Bearer test-token');
  });

  it('returns cached groups on the second call and does not re-fetch', async () => {
    const kv = createMockKv();
    const ctx1 = buildCtx({ email: 'alice@example.com', kv });
    const ctx2 = buildCtx({ email: 'alice@example.com', kv });
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      groupsApi([
        { name: 'principals', include: [{ email: { email: 'alice@example.com' } }] },
      ]),
    );
    await userGroups(ctx1);
    const second = await userGroups(ctx2);
    expect(second).toEqual(['principals']);
    expect(fetchSpy).toHaveBeenCalledOnce();
  });

  it('caches per-user with a 5-minute TTL', async () => {
    const kv = createMockKv();
    const ctx = buildCtx({ email: 'alice@example.com', kv });
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      groupsApi([{ name: 'kids', include: [] }]),
    );
    await userGroups(ctx);
    const ttls = Array.from(kv._ttls.values());
    expect(ttls).toContain(300);
  });

  it('lowercases the email when matching (case-insensitive)', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      groupsApi([
        { name: 'principals', include: [{ email: { email: 'alice@example.com' } }] },
      ]),
    );
    const result = await userGroups(buildCtx({ email: 'Alice@EXAMPLE.com' }));
    expect(result).toEqual(['principals']);
  });

  it('returns [] when the Cloudflare API returns non-2xx', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('Forbidden', { status: 403 }),
    );
    expect(await userGroups(buildCtx({ email: 'alice@example.com' }))).toEqual([]);
  });

  it('returns [] when fetch throws', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('network'));
    expect(await userGroups(buildCtx({ email: 'alice@example.com' }))).toEqual([]);
  });

  it('returns [] when the API returns success:false', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ success: false, errors: [{ message: 'no perms' }] })),
    );
    expect(await userGroups(buildCtx({ email: 'alice@example.com' }))).toEqual([]);
  });

  it('returns [] when API token is missing (misconfiguration)', async () => {
    expect(await userGroups(buildCtx({ email: 'alice@example.com', apiToken: '' }))).toEqual([]);
  });

  it('returns multiple matching groups in API order', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      groupsApi([
        { name: 'principals', include: [{ email_domain: { domain: 'example.com' } }] },
        { name: 'paternal-grandparents', include: [{ email: { email: 'someone-else@example.com' } }] },
        { name: 'staff', include: [{ email: { email: 'alice@example.com' } }] },
      ]),
    );
    expect(await userGroups(buildCtx({ email: 'alice@example.com' }))).toEqual([
      'principals',
      'staff',
    ]);
  });
});

/* ----------------------------- hasGroup ----------------------------- */

describe('hasGroup', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('returns true when the caller is in the named group', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      groupsApi([
        { name: 'principals', include: [{ email: { email: 'alice@example.com' } }] },
      ]),
    );
    expect(await hasGroup(buildCtx({ email: 'alice@example.com' }), 'principals')).toBe(true);
  });

  it('returns false when the caller is not in the named group', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      groupsApi([
        { name: 'kids', include: [{ email: { email: 'alice@example.com' } }] },
      ]),
    );
    expect(await hasGroup(buildCtx({ email: 'alice@example.com' }), 'principals')).toBe(false);
  });

  it('returns false when no JWT (fail-closed)', async () => {
    expect(await hasGroup(buildCtx({ noJwt: true }), 'principals')).toBe(false);
  });
});

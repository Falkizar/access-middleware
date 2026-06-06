/**
 * Tests for the JWT-verifying Pages middleware.
 *
 * The middleware does cryptographic JWT verification against Cloudflare's
 * JWKS, so a "real" integration test would either need to mint signed
 * JWTs in-test or hit a stub JWKS endpoint. We take a focused approach:
 *
 *   - Pure pre-conditions (missing env, missing JWT) are tested directly
 *     — no jose interaction needed.
 *   - The verification path is tested by mocking `jose.jwtVerify` so we
 *     can drive its behavior (resolve = allow, throw = deny). This
 *     verifies the middleware honors jose's verdict rather than the
 *     internals of jose's signature check.
 *
 * The cryptographic guarantee itself is provided by jose; we trust
 * it to verify signatures correctly. What's important here is that
 * the middleware fails closed on every error path.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

vi.mock('jose', async () => {
  const actual = await vi.importActual<typeof import('jose')>('jose');
  return {
    ...actual,
    createRemoteJWKSet: vi.fn(() => 'fake-jwks-object'),
    jwtVerify: vi.fn(),
  };
});

import { jwtVerifyingMiddleware, _resetJwksCacheForTesting } from '../src/middleware';
import { jwtVerify } from 'jose';
import type { MiddlewareEnv } from '../src/types';

function buildCtx(opts: {
  headers?: Record<string, string>;
  env?: Partial<MiddlewareEnv>;
  nextResponse?: Response;
} = {}) {
  const env: MiddlewareEnv = {
    ACCESS_TEAM_DOMAIN: 'https://team.cloudflareaccess.com',
    ACCESS_APP_AUD: 'test-aud',
    ...opts.env,
  } as MiddlewareEnv;
  const next = vi.fn(async () => opts.nextResponse ?? new Response('ok'));
  return {
    ctx: {
      request: new Request('https://app.example.com/', { headers: opts.headers ?? {} }),
      functionPath: '/',
      env,
      params: {},
      waitUntil: () => {},
      passThroughOnException: () => {},
      next,
      data: {},
    } as unknown as Parameters<typeof jwtVerifyingMiddleware>[0],
    next,
  };
}

beforeEach(() => {
  _resetJwksCacheForTesting();
  vi.mocked(jwtVerify).mockReset();
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('jwtVerifyingMiddleware', () => {
  it('returns 500 with reject reason when ACCESS_TEAM_DOMAIN is missing', async () => {
    const { ctx, next } = buildCtx({
      env: { ACCESS_TEAM_DOMAIN: '', ACCESS_APP_AUD: 'aud' } as MiddlewareEnv,
      headers: { 'Cf-Access-Jwt-Assertion': 'whatever' },
    });
    const res = await jwtVerifyingMiddleware(ctx);
    expect(res.status).toBe(500);
    expect(res.headers.get('X-Falkizar-Reject-Reason')).toBe('server misconfigured');
    expect(next).not.toHaveBeenCalled();
  });

  it('returns 500 when ACCESS_APP_AUD is missing', async () => {
    const { ctx } = buildCtx({
      env: { ACCESS_TEAM_DOMAIN: 'https://team.cf', ACCESS_APP_AUD: '' } as MiddlewareEnv,
      headers: { 'Cf-Access-Jwt-Assertion': 'whatever' },
    });
    const res = await jwtVerifyingMiddleware(ctx);
    expect(res.status).toBe(500);
  });

  it('returns 403 with "missing JWT" when there is no JWT header or cookie', async () => {
    const { ctx, next } = buildCtx({ headers: {} });
    const res = await jwtVerifyingMiddleware(ctx);
    expect(res.status).toBe(403);
    expect(res.headers.get('X-Falkizar-Reject-Reason')).toBe('missing JWT');
    expect(next).not.toHaveBeenCalled();
  });

  it('returns 403 with "invalid JWT" when jose.jwtVerify throws', async () => {
    vi.mocked(jwtVerify).mockRejectedValue(new Error('bad sig'));
    const { ctx, next } = buildCtx({
      headers: { 'Cf-Access-Jwt-Assertion': 'header.payload.sig' },
    });
    const res = await jwtVerifyingMiddleware(ctx);
    expect(res.status).toBe(403);
    expect(res.headers.get('X-Falkizar-Reject-Reason')).toBe('invalid JWT');
    expect(await res.text()).toBe('Forbidden');
    expect(next).not.toHaveBeenCalled();
  });

  it('calls ctx.next() when jose.jwtVerify succeeds', async () => {
    vi.mocked(jwtVerify).mockResolvedValue({ payload: { email: 'a@b' } } as any);
    const expected = new Response('downstream', { status: 200 });
    const { ctx, next } = buildCtx({
      headers: { 'Cf-Access-Jwt-Assertion': 'header.payload.sig' },
      nextResponse: expected,
    });
    const res = await jwtVerifyingMiddleware(ctx);
    expect(next).toHaveBeenCalledOnce();
    expect(res).toBe(expected);
  });

  it('passes the expected issuer + audience to jwtVerify', async () => {
    vi.mocked(jwtVerify).mockResolvedValue({ payload: {} } as any);
    const { ctx } = buildCtx({
      env: { ACCESS_TEAM_DOMAIN: 'https://teamX.cloudflareaccess.com', ACCESS_APP_AUD: 'audX' } as MiddlewareEnv,
      headers: { 'Cf-Access-Jwt-Assertion': 'header.payload.sig' },
    });
    await jwtVerifyingMiddleware(ctx);
    const [token, _jwks, opts] = vi.mocked(jwtVerify).mock.calls[0];
    expect(token).toBe('header.payload.sig');
    expect(opts).toEqual({
      issuer: 'https://teamX.cloudflareaccess.com',
      audience: 'audX',
    });
  });

  it('accepts the JWT from the CF_Authorization cookie if the header is missing', async () => {
    vi.mocked(jwtVerify).mockResolvedValue({ payload: {} } as any);
    const { ctx } = buildCtx({
      headers: { Cookie: 'theme=dark; CF_Authorization=jwt.from.cookie; other=val' },
    });
    const res = await jwtVerifyingMiddleware(ctx);
    expect(res.status).toBe(200);
    expect(vi.mocked(jwtVerify).mock.calls[0][0]).toBe('jwt.from.cookie');
  });

  it('sets no-cache + noindex headers on a rejection', async () => {
    const { ctx } = buildCtx({});
    const res = await jwtVerifyingMiddleware(ctx);
    expect(res.headers.get('Cache-Control')).toBe('no-store, max-age=0');
    expect(res.headers.get('X-Robots-Tag')).toBe('noindex, nofollow');
  });
});

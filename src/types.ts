/**
 * Shared types for the Cloudflare Access middleware + get-identity
 * helper. Consumers' own Env interfaces extend these so app-specific
 * bindings (DB, R2, etc.) coexist with the shared auth surface.
 */

/** Env shape required by the JWT-verifying middleware. */
export interface MiddlewareEnv {
  /** `https://<team>.cloudflareaccess.com` — for JWKS fetch + iss verification. */
  ACCESS_TEAM_DOMAIN: string;
  /** Access application's AUD tag — for aud claim verification. */
  ACCESS_APP_AUD: string;
}

/** Env shape required by the get-identity helper. */
export interface IdentityEnv {
  /** `https://<team>.cloudflareaccess.com` — currently unused by the helper
   *  but kept for symmetry with MiddlewareEnv, since both layers typically
   *  share the team domain. Safe to ignore on the helper-only path. */
  ACCESS_TEAM_DOMAIN: string;
  /** Cloudflare account ID — used by the helper to query the Access Groups API. */
  CLOUDFLARE_ACCOUNT_ID: string;
  /** Cloudflare API token with at minimum `Access: Organizations, Identity
   *  Providers, and Groups: Read`. Never exposed in responses. */
  CLOUDFLARE_API_TOKEN: string;
  /** KV namespace caching email-hash → groups and the global group list. */
  GROUPS_CACHE: KVNamespace;
}

/** Convenience: an Env that has both the middleware AND the helper
 *  bindings. Most app Envs will extend this and add app-specific
 *  fields (DB, R2, etc.) on top. */
export interface AccessEnv extends MiddlewareEnv, IdentityEnv {}

/** Minimal context shape the helper needs: just request + env.
 *  Pages Functions `EventContext<Env, ...>` satisfies this structurally. */
export interface IdentityCtx {
  request: Request;
  env: IdentityEnv;
}

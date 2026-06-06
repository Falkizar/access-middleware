/**
 * @falkizar/access-middleware
 *
 * Cloudflare Access JWT-verifying Pages middleware + get-identity
 * helper for the Falkizar family hub. Canonical implementation; the
 * earlier per-app copies in web-hub and kids-library now import from
 * here.
 *
 * Two surfaces:
 *
 * 1. `jwtVerifyingMiddleware` — drop into any Pages project's
 *    `functions/_middleware.ts` as defense-in-depth behind
 *    Cloudflare Access.
 *
 * 2. `userGroups` / `hasGroup` — resolve the caller's Access group
 *    membership inside any Pages Function. Reads the verified JWT,
 *    queries Cloudflare's Access Groups API, evaluates include rules.
 *
 * See README.md and web-hub/docs/access-control.md for the full
 * security model.
 */

export { jwtVerifyingMiddleware, _resetJwksCacheForTesting } from './middleware';
export {
  userGroups,
  hasGroup,
  extractEmailFromJwt,
  evaluateIncludeRules,
  fetchAccessGroups,
} from './get-identity';
export type {
  MiddlewareEnv,
  IdentityEnv,
  IdentityCtx,
  AccessEnv,
} from './types';

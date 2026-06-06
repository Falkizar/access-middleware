# @falkizar/access-middleware

Cloudflare Access JWT-verifying Pages middleware + group-resolving helper for the Falkizar family hub.

Canonical implementation. Web-hub and kids-library import from here. Future apps under the [`Falkizar`](https://github.com/Falkizar) org should do the same instead of copying.

## Why this exists

Cloudflare Access gates traffic at the network edge. Inside a Pages Function, two things you'll always want to do:

1. **Defense-in-depth**: cryptographically verify the `Cf-Access-Jwt-Assertion` header against Cloudflare's JWKS, so the function refuses to serve anything if the Access layer is bypassed or misconfigured.
2. **Per-group authorization**: decide what to render or reject based on which Access groups the caller belongs to.

Both pieces used to live as identical copies in every consumer repo. Extracted here once the helper had two consumers; mandatory for future apps so there's only one place to fix a security bug.

## Install

```bash
npm install github:Falkizar/access-middleware#v1.0.0
```

Pin to a tag (don't depend on `main`) so deploys are deterministic.

## Usage

### Middleware (mandatory on every app)

```ts
// functions/_middleware.ts
import { jwtVerifyingMiddleware } from '@falkizar/access-middleware';
export const onRequest = jwtVerifyingMiddleware;
```

Required Pages env vars (wire via Terraform or `wrangler.toml`):

| Variable | Value |
|---|---|
| `ACCESS_TEAM_DOMAIN` | `https://<team>.cloudflareaccess.com` |
| `ACCESS_APP_AUD` | The Access application's AUD tag (output of the TF resource) |

### Per-route public carve-outs

Don't skip the middleware wholesale on a gated app. If a specific path *must* be public (webhook, health check, ACME challenge), wrap with a path allowlist:

```ts
import { jwtVerifyingMiddleware } from '@falkizar/access-middleware';

const PUBLIC_PATHS = new Set(['/api/webhook/stripe', '/healthz']);

export const onRequest: PagesFunction = async (ctx) => {
  const path = new URL(ctx.request.url).pathname;
  if (PUBLIC_PATHS.has(path)) return ctx.next();
  return jwtVerifyingMiddleware(ctx);
};
```

### Group membership (per-user authorization)

```ts
import { hasGroup, userGroups } from '@falkizar/access-middleware';

export const onRequestPost: PagesFunction = async (ctx) => {
  if (!(await hasGroup(ctx, 'principals'))) {
    return new Response('Forbidden', { status: 403 });
  }
  // ... do principal-only work
};
```

Required env on top of the middleware variables:

| Variable | Value |
|---|---|
| `CLOUDFLARE_ACCOUNT_ID` | The account ID |
| `CLOUDFLARE_API_TOKEN` | Scoped token: `Access: Organizations, Identity Providers, and Groups: Read` (read-only) |
| `GROUPS_CACHE` | A KV namespace binding |

### Env types

For TypeScript apps, extend the shared `AccessEnv` interface so your own `Env` includes all the bindings the package needs:

```ts
import type { AccessEnv } from '@falkizar/access-middleware';

interface Env extends AccessEnv {
  DB: D1Database;
  COVERS: R2Bucket;
  // ... app-specific bindings
}
```

## Trust model

- The middleware does **cryptographic** JWT verification against the JWKS at `<team>.cloudflareaccess.com/cdn-cgi/access/certs`. Verifies signature + `iss` + `aud` + expiry.
- The helper (`userGroups` / `hasGroup`) does NOT re-verify the JWT — it `decodeJwt`s the already-verified header to extract email. Safe because the middleware would have 403'd anything invalid before the helper runs.
- Group resolution is **API-side**: the helper hits `GET /accounts/{id}/access/groups` and runs include-rule matching against the verified email. The `/cdn-cgi/access/get-identity` endpoint does NOT include a `groups` field for personal OIDC IdPs (gmail-via-Google), confirmed by diagnostic probes.
- Fail-closed everywhere. Missing JWT, expired JWT, API failure, malformed response → empty groups → `hasGroup()` returns false → handler should 403.

## Releasing

```bash
# Edit src/*.ts, add tests, run vitest
npm test

# When green:
git commit -am "..."
# Bump version in package.json
npm version <major|minor|patch>     # writes the tag locally
git push --follow-tags

# Consumers update to the new tag in their package.json:
#   "@falkizar/access-middleware": "github:Falkizar/access-middleware#v1.0.1"
```

Tag everything so consumers can pin deterministically.

## See also

- [web-hub/docs/access-control.md](https://github.com/Falkizar/web-hub/blob/main/docs/access-control.md) — overall auth model + group structure
- [web-hub/docs/decisions.md](https://github.com/Falkizar/web-hub/blob/main/docs/decisions.md) — entries from 2026-06-05 capture why this implementation exists in this shape

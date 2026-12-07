# ADR-0005: Embedded, optional dashboard
**Decision.** There are two web bundles:
- `web/login`: login, consent, account self-service. It is **always** compiled in, because the protocols need it.
- `web/dashboard`: the admin UI. *(Superseded by amendment 2 below: it is now a separate container.)* Originally: embedded with `go:embed`. It is turned off at runtime with `ui.dashboard: false`, or excluded at build time with `-tags noui`, which gives a smaller binary.

Both are SvelteKit static builds, chosen for small bundles and no Node runtime in production. The dashboard only uses the public REST API, with no private endpoints.

**Consequences.** The external admin panel and the built-in dashboard reach feature parity through the same API.

## Amendment (2026-12-05, start of P1)
**The login, consent and account pages are server-rendered Go templates (`html/template`), not SvelteKit.** They are always on and security-critical, and there are only a handful of them. Server rendering gives a strict CSP with no client bundle, nothing to hydrate, and no Node toolchain in the build. The only JavaScript is a small script for WebAuthn passkeys. **The admin dashboard stays SvelteKit**, embedded and optional, as decided above.

## Amendment 2 (2026-12-05): the console is a separate container
At the owner's request (ADR-0016), the admin console is **not embedded** in the runtime binary. It is a separate static image (`latchkey-console`), so it can be dropped once the external admin panel exists. The runtime image holds only the API, the protocols and the login pages.
- **Serving:** a tiny static web server image. Alternatively, Caddy's `file_server` from a volume, or the S3 bucket in server-configs (garage).
- **Same-origin routing through Caddy** (no CORS, and cookies stay first-party): `auth.<domain>/console/*` goes to the console container, and everything else on `auth.<domain>` goes to the runtime. Example labels are in docs/13.
- The console only uses the public REST API, as before.

## Amendment 3 (2026-12-07): console stack
SvelteKit **3** (config lives in `vite.config.ts`; `#lib` instead of `$lib`; `resolve()` from `$app/paths` instead of `base`). Dependencies are pinned and installed with pnpm's `minimumReleaseAge` of 14 days (`console/pnpm-workspace.yaml`), so a freshly published (possibly compromised) package version is never pulled in. The image is `caddy:2-alpine` (about 92 MB); a smaller static server can replace it later without changing anything else.

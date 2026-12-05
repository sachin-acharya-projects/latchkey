# ADR-0005: Embedded, optional dashboard
**Decision.** There are two web bundles:
- `web/login`: login, consent, account self-service. It is **always** compiled in, because the protocols need it.
- `web/dashboard`: the admin UI. It is embedded with `go:embed`. It is turned off at runtime with `ui.dashboard: false`, or excluded at build time with `-tags noui`, which gives a smaller binary.

Both are SvelteKit static builds, chosen for small bundles and no Node runtime in production. The dashboard only uses the public REST API, with no private endpoints.

**Consequences.** The external admin panel and the built-in dashboard reach feature parity through the same API.

## Amendment (2026-12-05, start of P1)
**The login, consent and account pages are server-rendered Go templates (`html/template`), not SvelteKit.** They are always on and security-critical, and there are only a handful of them. Server rendering gives a strict CSP with no client bundle, nothing to hydrate, and no Node toolchain in the build. The only JavaScript is a small script for WebAuthn passkeys. **The admin dashboard stays SvelteKit**, embedded and optional, as decided above.

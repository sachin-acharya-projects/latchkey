# ADR-0005: Embedded, optional dashboard
**Decision.** There are two web bundles:
- `web/login`: login, consent, account self-service. It is **always** compiled in, because the protocols need it.
- `web/dashboard`: the admin UI. It is embedded with `go:embed`. It is turned off at runtime with `ui.dashboard: false`, or excluded at build time with `-tags noui`, which gives a smaller binary.

Both are SvelteKit static builds, chosen for small bundles and no Node runtime in production. The dashboard only uses the public REST API, with no private endpoints.

**Consequences.** The external admin panel and the built-in dashboard reach feature parity through the same API.

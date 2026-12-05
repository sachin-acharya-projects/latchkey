# ADR-0012: Naming (Accepted)
**Decision.** The product is **Latchkey**, replacing the working name "NetGuard", which collides with many existing products.

| Thing | Value |
|---|---|
| Go module | `github.com/sachin-acharya-projects/latchkey` |
| Binary / CLI | `latch` |
| Env var prefix | `LATCH_` |
| Resource name prefix | `lk:` (e.g. `lk:jellyfin/library/kids`) |
| Token prefixes | `lks_` (session), `lkk_` (API key), `lkr_` (refresh) |
| Cookies | `lk_session`, `lk_flow` |
| Built-in admin App slug | `latchkey` (actions `latchkey:users.read`, …) |

**Still to check:** trademark, domain, and GHCR/Docker Hub namespace availability before the first public release.

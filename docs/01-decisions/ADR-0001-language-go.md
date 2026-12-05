# ADR-0001: Language is Go
**Context.** The owner wants something lightweight and fast that can grow to full Keycloak/IAM-level features. Go and Rust were the candidates.

**Decision.** Use Go (latest stable release, 1.2x or later).

**Why Go over Rust:**
- **Protocol libraries.** Go has `zitadel/oidc` (OpenID-certified provider), `crewjam/saml` (IdP and SP), mature LDAP server libraries (the glauth lineage), `go-webauthn/webauthn`, `pquerna/otp`, and SCIM client libraries. Rust's LDAP-server and SAML-IdP options are immature, so we would have to build them ourselves, which brings protocol risk.
- **Footprint.** A Go static binary idles at about 20–60 MB, which meets the 64 MB target. Rust's advantage here (roughly 10–20 MB) is not worth months of extra work.
- **Development speed and maintainability** are higher for a solo or small team. Concurrency is simple through goroutines, used for the LDAP server and workers.
- **Ecosystem fit.** The same ecosystem as Caddy, Authelia and Dex. `sqlc`, `goose`, `oapi-codegen` and `cel-go` are all available.

**Consequences.** We need GC tuning (`GOMEMLIMIT`) to keep memory flat. A single static binary builds for amd64 and arm64.

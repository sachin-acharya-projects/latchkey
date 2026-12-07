# ADR-0002: Build from scratch on certified protocol libraries (no fork)
**Context.** Forking Authentik (Python/Django) or Keycloak (Java/Quarkus) inherits their object models, which are the source of the complexity we want to remove, plus a heavy runtime. Writing OAuth, SAML and WebAuthn from scratch is a security risk.

**Decision.** Write our own domain model, policy engine, API, UX and storage. Delegate protocol mechanics to well-tested libraries:

| Concern | Library (candidate) |
|---|---|
| OIDC/OAuth2 OP | `github.com/zitadel/oidc/v3` (`op` package) |
| SAML IdP | `github.com/crewjam/saml` |
| WebAuthn | `github.com/go-webauthn/webauthn` |
| TOTP | `github.com/pquerna/otp` |
| LDAP server | `github.com/jimlambrt/gldap` (alternative: the glauth fork of `nmcclain/ldap`) |
| JOSE/JWT | `github.com/go-jose/go-jose/v4` |
| Password hashing | `golang.org/x/crypto/argon2` |
| Confusables / PRECIS | `golang.org/x/text/secure/precis` + a UTS #39 skeleton table |
| Expressions | `github.com/google/cel-go` |
| HTTP router | `github.com/go-chi/chi/v5` |
| SQL | hand-written portable SQL on `database/sql` with `pgx/v5` / `modernc.org/sqlite` (pure Go, so no CGO); see the ADR-0003 amendment |
| Migrations | `pressly/goose` |
| OpenAPI | `oapi-codegen` (strict server) |

**Consequences.** We own correctness of the domain logic only, and protocol conformance comes from the libraries plus our conformance tests. Each library sits behind an internal adapter interface, so it can be swapped later.

## Amendment (2026-12-07)
OIDC is implemented on `zitadel/oidc/v3` (`internal/oidcop`). Latchkey supplies storage, sign-in (the `/oauth2/login` bridge to its own pages and access decisions), claims and keys; the library handles request validation, PKCE, token endpoint rules and error responses. Fosite was not needed.

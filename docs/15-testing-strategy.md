# 15: Testing strategy

## Test pyramid
| Layer | Tooling | Scope |
|---|---|---|
| Unit | `go test`, `testify`/`is` | Domain services, normalization, templates, crypto helpers |
| **Authz table tests** | YAML fixtures → evaluator | Every policy feature, deny precedence, boundaries, guardrails, conditions, step-up obligations. Golden explainer output. |
| Property and fuzz | `go test -fuzz` | Policy documents, LDAP filters, SAML input, username skeletons, templates |
| Store | testcontainers (Postgres) plus in-memory SQLite | Each query on both dialects, plus migrations up from an empty DB and from the previous release |
| API contract | Request/response validation against `openapi.yaml` (kin-openapi) | Every handler |
| Protocol conformance | OpenID conformance suite (Docker), SCIM validator, SAML test SP, `ldapsearch`/`ldapwhoami` scripts | Per protocol phase |
| Integration | `deploy/test-stack/compose.yml`: Caddy, Latchkey, whoami, Grafana, Gitea, Jellyfin, a mock SCIM SP | Real end-to-end flows |
| E2E UI | Playwright | Login (password, TOTP, passkey through a virtual authenticator), the add-app wizard, matrix edits with preview, rename, invites |
| Security | gosec, govulncheck, ZAP baseline on the login and API, custom attack tests | See the list below |
| Performance | `go test -bench`, k6 against `/fwd/verify` and `/oauth2/token` | Budgets from [02](02-architecture.md) |

## Must-have attack tests
- Rename to someone else's name, to a confusable name, to a tombstoned name, or to a reserved name: all rejected.
- LDAP: a bind through app A's DN with app B's service account fails, a cross-subtree search returns nothing, and the timing of an unknown user matches a wrong password.
- Forward-auth: a spoofed `X-Forwarded-Host` from an untrusted IP is rejected, an incoming `Remote-User` is stripped, and `rd` to a foreign host is rejected.
- OIDC: code reuse revokes the issued tokens, refresh reuse revokes the family, a redirect URI that differs by a trailing slash is rejected, and a missing PKCE is rejected for public clients.
- Route rules: an app_native request with a valid app token for a user without a grant is denied; an unmappable token is denied; a forged `Authorization` header with no valid token is denied by introspection; a `public` rule still enforces zones; a CLI never gets a `302`.
- A revoked grant fails the next refresh or forward-auth check within the cache TTL (30 s or less).
- Admin API: a delegated admin scoped to `family` can't modify `admins`, and a boundary blocks escalation.

## Real-application checks (done by hand so far; to automate in deploy/test-stack)
| Date | Stack | Result |
|---|---|---|
| 2026-12-05 | Caddy 2.11 + Latchkey + whoami | Sign-in, redirect back, cookie across subdomains, 403 without a grant, forged `Remote-*` headers never reach the app |
| 2026-12-07 | Caddy 2.11 + **Gitea 1.24.7** + Latchkey, using `examples/route-rules/gitea.yaml` | Gitea API with a real token works (unknown token 401, unmapped Gitea user 403, web UI goes to sign-in); real `git clone` and `git push` over HTTPS work; disabling the user in Latchkey blocks the token and git at once. **Found a bug the fake Gitea had hidden:** git only sends credentials after a `Basic` challenge, so the gate now challenges with `Basic`. |

| 2026-12-07 | Caddy 2.11 + **Grafana 13.3.2** + Latchkey (OIDC, Generic OAuth with PKCE) | Full sign-in through Latchkey's page and back into Grafana; `preferred_username`, email and the `groups` claim mapped to Grafana Admin; a user without a grant was refused. Client registered with `latch apps oidc`. |

| 2026-12-07 | **Real Chrome** (puppeteer-core) + Caddy + Latchkey + console (`make e2e`) | Owner sign-in with forced MFA enrollment, the console's main flows, and passkey registration and sign-in with Chrome's virtual authenticator. **Found three bugs the Go tests could not:** (1) `Referrer-Policy: no-referrer` made Chrome send `Origin: null`, so the CSRF check blocked every sign-in; (2) an owner created by the CLI could sign in without MFA during the 5 s before the server noticed (now re-checked at sign-in); (3) a missing favicon. |

| 2026-12-08 | **Home server** (first deploy) | Crash loop: `master_key_file: permission denied`. Compose file secrets keep host ownership (`chmod 600`, uid 1000), and the container ran as 65532. Fixed by running as `1000:1000`. The local test stack missed it because its key file was world-readable; it should create secrets with `chmod 600` like `make secrets`. |

**Still to check:** passkeys on a real phone.

## Release acceptance (from ADR-0016)
- Resource use is measured for every release: idle RSS, image size, p99 latency.
- Licence review of every dependency: no copyleft licence in the runtime image without an explicit decision.

## CI pipeline
lint → unit and authz → store (both DBs) → build (with ui and noui) → integration stack → conformance (nightly) → E2E (on PRs touching web/) → bench (compared against main) → image build, SBOM and signing (on tags).

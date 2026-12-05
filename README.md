# Latchkey: home-server identity provider (design docs)

> **Status:** Phase P0 (Foundation) in progress. See [docs/14-roadmap.md](docs/14-roadmap.md).
> **Name:** Latchkey (CLI `latch`). It replaced the working name "NetGuard"; see [ADR-0012](docs/01-decisions/ADR-0012-naming.md).

Latchkey is a lightweight, API-first identity provider and authorization server. It sits in front of every self-hosted service on the home server. It aims to replace Authentik and to approach the depth of Keycloak and AWS IAM, while staying simple to set up and operate.

## What makes it different
1. **Simple dashboard.** Each screen does one task. Advanced fields stay collapsed until you need them, and the access matrix is the main screen.
2. **Minimal setup.** One **App** object replaces Authentik's Application, Provider, Outpost, Flow, Stage and Binding. Adding an app takes a 3-step wizard.
3. **Templates for frequent actions.** App blueprints, access profiles and invite templates.
4. **One central system** for forward-auth, OIDC/OAuth2, LDAP, SAML and SCIM. All of them share one policy engine.
5. **Per-app identity.** A user can be `sachin` in Latchkey and `sachin-acharya` in Jellyfin, protected against hijacking.
6. **API-first.** REST and OpenAPI. The built-in dashboard is optional and can be turned off. A separate admin panel will be built later on top of the same API.

## Documentation map
| Doc | Content |
|---|---|
| [00 Vision & principles](docs/00-vision-and-principles.md) | Problems, goals, non-goals, success criteria |
| [01 Decisions (ADRs)](docs/01-decisions/) | One record per architectural decision |
| [02 Architecture](docs/02-architecture.md) | Components, module layout, request flows, runtime |
| [03 Domain model](docs/03-domain-model.md) | Entities, ERD, schema draft |
| [04 Authorization](docs/04-authorization.md) | Policy IR, layers, evaluation, explainer, PDP API |
| [05 Identity & per-app identity](docs/05-identity-and-per-app-identity.md) | Identity templates, overrides, anti-hijack |
| [06 Authentication](docs/06-authentication.md) | Login pipeline, MFA, sessions, recovery, email |
| [07 Protocols](docs/07-protocols/) | forward-auth, OIDC, LDAP, SAML, SCIM |
| [08 API](docs/08-api.md) | REST conventions, resources, auth, events |
| [09 Templates](docs/09-templates.md) | Blueprints, access profiles, invites |
| [10 Dashboard UX](docs/10-dashboard-ux.md) | Information architecture, screens, wireframes |
| [11 Security](docs/11-security.md) | Threat model, crypto, keys, audit |
| [12 Config & GitOps](docs/12-config-and-gitops.md) | `latchkey.yaml`, plan/apply, CLI |
| [13 Operations](docs/13-operations.md) | Deployment in server-configs, backups, migration from Authentik |
| [14 Roadmap](docs/14-roadmap.md) | Phases P0–P6 with tasks and acceptance criteria |
| [15 Testing strategy](docs/15-testing-strategy.md) | Conformance, integration, performance budgets |
| [16 Glossary](docs/16-glossary.md) | Terms |

## Tech summary
Go (single static binary) · Postgres or SQLite · REST + OpenAPI 3 · SvelteKit (embedded with `go:embed`, optional) · `zitadel/oidc`, `crewjam/saml`, `go-webauthn`, an LDAP server library · no Redis · target of 64 MB RAM or less at idle.

## Development
Requires Go 1.26 or later.

```bash
make test     # unit + authorization fixture tests (race detector on)
# Also run the store tests on Postgres (e.g. a throwaway container):
#   docker run -d --rm --name lk-pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55439:5432 postgres:17-alpine
#   LATCH_TEST_POSTGRES_DSN="postgres://postgres:test@127.0.0.1:55439/postgres?sslmode=disable" make test
make bench    # policy engine benchmark (budget: < 50 µs per decision)
make lint     # golangci-lint, including the layering rules
make build    # bin/latch

bin/latch migrate -db sqlite:///tmp/latchkey.db      # or postgres://…
# Explain a decision offline from a policy bundle:
bin/latch explain -f examples/policy-bundle.yaml -subject user:alice -group family \
  -resource lk:jellyfin -zone internet -ip 203.0.113.9
```

Authorization test cases live in `internal/authz/testdata/cases/*.yaml`. Adding a case means adding a YAML entry; no Go code is needed.

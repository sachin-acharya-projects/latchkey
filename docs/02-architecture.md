# 02: Architecture

## Component view
```
                         ┌──────────────────────────── latchkey (single Go binary) ────────────────────────────┐
 Browser ──HTTPS──► Caddy│  HTTP :9000                                                         LDAP :3389/636 │◄── LDAP apps
   │        │ forward_auth│  ┌─────────┐ ┌──────────┐ ┌────────┐ ┌────────┐ ┌──────────┐ ┌──────────┐ ┌──────┐  │
   │        └────────────►│  │ fwdauth │ │   oidc   │ │  saml  │ │ authz  │ │ REST API │ │ web UI   │ │ ldap │  │
   │                      │  │ adapter │ │ adapter  │ │adapter │ │ PDP API│ │ /api/v1  │ │login+dash│ │adapt.│  │
   │                      │  └────┬────┘ └────┬─────┘ └───┬────┘ └───┬────┘ └────┬─────┘ └────┬─────┘ └──┬───┘  │
   │                      │       └───────────┴───────────┴─────┬────┴───────────┴────────────┴──────────┘      │
   │                      │                          ┌──────────▼──────────┐                                     │
   │                      │                          │  core services      │  users, groups, apps, grants,       │
   │                      │                          │  (domain layer)     │  identities, templates, sessions    │
   │                      │                          └───┬────────┬────────┘                                     │
   │                      │        ┌─────────────────────▼─┐   ┌──▼─────────────┐   ┌─────────────────────┐      │
   │                      │        │ authz engine + cache  │   │ authn (pwd,     │   │ events / outbox     │──────┼──► SCIM targets,
   │                      │        │ explainer, simulator  │   │ webauthn, totp) │   │ workers             │      │    webhooks, SMTP
   │                      │        └───────────┬───────────┘   └────────┬────────┘   └──────────┬──────────┘      │
   │                      │                    └────────────┬───────────┴───────────────────────┘                 │
   │                      │                         ┌───────▼────────┐   ┌──────────────┐                         │
   │                      │                         │ store (sqlc)   │   │ crypto/keys  │                         │
   │                      │                         └───────┬────────┘   └──────────────┘                         │
   │                      └─────────────────────────────────┼──────────────────────────────────────────────────────┘
   │                                              Postgres / SQLite
```
**Layering rule (enforced with `depguard`/`go-arch-lint`):**
`protocols/*`, `api`, `web` → `core` → `authz`, `authn`, `store`, `crypto`, `events`.
Protocol adapters never touch `store` directly, and `core` never imports a protocol package.

## Module layout
```
cmd/latchkey/                 main: `serve`, `apply`, `plan`, `export`, `import authentik`, `admin reset`, `migrate`, `keys rotate`
internal/
  core/
    users/ groups/ apps/ grants/ identities/ templates/ sessions/ networkzones/ serviceaccounts/
  authz/
    ir/            statement types, compilation from grants/profiles
    eval/          evaluator, condition functions, CEL integration
    explain/       trace building, "why" rendering
    cache/         decision cache + invalidation
  authn/
    password/ webauthn/ totp/ recovery/ magiclink/ pipeline/ (login state machine) stepup/
  protocols/
    fwdauth/ oidc/ ldap/ saml/ scim/ authzen/
  api/             generated server interfaces + handlers (thin → core)
  store/
    queries/*.sql  sqlc input
    postgres/ sqlite/ migrations/
  events/          outbox writer, dispatcher, workers (audit, scim, webhook, mail, cache)
  crypto/          keyring (JWK sets), AEAD secrets, hash-chain
  config/          static config (file/env), gitops (YAML schema, plan, apply)
  discovery/       docker label scanner (read-only)
  platform/        logging (slog), metrics (prometheus), tracing (otel), ratelimit, httpx
web/
  login/           SvelteKit (always on)
  dashboard/       SvelteKit (optional)
blueprints/        *.yaml app blueprints, embedded
api/openapi.yaml
deploy/            Dockerfile, compose example, Caddy snippet
```

## Request flows
### Forward-auth (Caddy)
1. Caddy receives `GET https://jellyfin.home.example/` and calls `GET http://latchkey:9000/fwd/verify` with the `X-Forwarded-{Host,Uri,Method,For,Proto}` headers and the cookies.
2. `fwdauth` resolves the App by host (exact host match first, then wildcard; the lookup is cached).
3. It reads the session cookie `lk_session` (on the parent domain) and loads the session from the cache or DB.
   - With no session: it returns `302` to `https://auth.home.example/login?rd=<original>`, or `401` for non-browser requests (based on `Accept`).
4. It calls `authz.Decide(subject, "<app>:access", "lk:<app>", ctx{ip, zone, mfa, auth_time})`.
   - If denied: `403`, which renders a friendly page with a "request access" link (P4).
   - If allowed: `200` with the identity headers `Remote-User` (per-app username), `Remote-User-Id`, `Remote-Email`, `Remote-Name`, `Remote-Groups` (per-app role or group mapping), and `Remote-Roles`.
5. Caddy copies the headers upstream with `copy_headers`.

### OIDC authorization code with PKCE
`/oauth2/authorize`:
1. Validate the client, redirect URI and PKCE.
2. Run the login pipeline if there is no session, or if `max_age`/`acr` needs step-up.
3. Call `authz.Decide(..., "<app>:access")`.
4. Ask for consent if the app requires it.
5. Issue a code.

`/oauth2/token`:
- The code becomes an access token, an ID token and a refresh token.
- The claims come from the per-app identity and the role mapping.
- Signing uses the active key from the keyring.

Refresh re-evaluates authz, so a revoked grant means the refresh fails.

### LDAP bind and search
1. The app binds as `cn=svc,ou=<app>,dc=latchkey`. The App's service secret is verified, and the connection is marked with `app=<app>`.
2. A search on `ou=users,ou=<app>,dc=latchkey` returns the **virtual view**: users granted `<app>:access` (with conditions evaluated as `ldap` context), with attributes rendered from AppIdentity.
3. A user bind as `uid=sachin-acharya,ou=users,ou=<app>,…`:
   - The (app, skeleton) index resolves it to the user.
   - The password or app password is verified.
   - `Decide` is called.
   - Success or `invalidCredentials` is returned. No user-enumeration differences are visible.

### SAML SP-initiated
An AuthnRequest goes to `/saml/<app>/sso`. The login pipeline and `Decide` run, then the IdP returns a signed Response containing NameID from AppIdentity and attributes from the role mapping.

### SCIM push
Domain events (user.updated, grant.created, …) go to the outbox. The SCIM worker computes the desired state per App, as the set of granted users with their AppIdentity, and runs `PUT`/`PATCH`/`DELETE` (deactivate) against the app's SCIM endpoint. Each object's sync status is stored.

## Runtime and configuration
- **Static config** comes from `latchkey.toml` or from env vars `LATCH_*`: listeners, DSN, external URL, cookie domain, trusted proxies, master key file, feature toggles (`features.ldap`, `features.scim`, `features.saml`, `features.docker_discovery`). The admin console is a separate container (ADR-0005 amendment 2).
- **Dynamic config** (apps, users, policies) lives in the DB and is managed through the API, the UI or GitOps.
- **Ports:** `9000` HTTP (behind Caddy) and `3389`/`636` LDAP (optional), plus `9100` metrics (optional, internal only).
- **Concurrency:** the HTTP server and LDAP server run as goroutines. Workers are goroutines too, and `singleflight` coordinates cache fills.
- **Caching:**
  - App-by-host map: invalidated on app changes.
  - Session cache: 30 s TTL plus invalidation on revoke.
  - Decision cache keyed by `(session, app, action)`: 30 s TTL plus event invalidation.
  - Effective group membership: invalidated on membership change.
- **HA (later):** stateless nodes share Postgres. `LISTEN/NOTIFY` broadcasts cache invalidation, and workers elect a leader with `pg_advisory_lock`.

## Resource budgets
| Metric | Target |
|---|---|
| Idle RSS | 64 MB or less (`GOMEMLIMIT=96MiB` default) |
| Cold start (incl. migrations check) | under 1 s |
| fwd-auth p99 (warm) | under 5 ms |
| Token endpoint p99 | under 50 ms (argon2 is excluded because it only runs at login) |
| Binary size | 40 MB or less with the dashboard, 30 MB or less with `noui` |
| Container image | distroless/static, non-root |

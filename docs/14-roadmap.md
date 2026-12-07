# 14: Roadmap
Each phase ends with a usable product state and its acceptance criteria. Estimates assume one developer.

## P0: Foundation (about 3–4 weeks)
**Tasks**
- [x] Repo scaffolding (2026-12-05: layout, Makefile, golangci-lint with depguard layering rules, CI workflow):
  - Go module and directory layout as in [02](02-architecture.md)
  - Makefile and golangci-lint with depguard layering rules
  - CI: lint, test, vuln check, build
- [x] Static config loader (TOML + `LATCH_*` env, built for server-configs: DB parts plus password file, master key from any random string 32+ chars) and slog logging. *(2026-12-05)*
- [x] Store (2026-12-05: portable SQL instead of sqlc, see the ADR-0003 amendment; P0 tables; tested on SQLite and Postgres 17):
  - goose migrations with the full core schema from [03](03-domain-model.md), including `realm_id`
  - sqlc for Postgres and SQLite
  - a test harness running both dialects
- [x] crypto (2026-12-05): master key → HKDF sub-keys per purpose; AES-256-GCM box bound to the storage context, with key ids for master-key rotation; random tokens and token hashing; pairwise subjects; signing-key ring (ES256 default, RS256 for legacy apps) with next/active/retired states, automatic 30-day rotation, 7-day pre-publish, and private keys encrypted in `signing_keys`. `serve` requires the master key.
- [x] Core services (2026-12-05): users, groups (nesting of 1 or less), apps (hosts, roles, actions), network zones (with an implicit `internet` zone), grants and policies validated against real data. Every change is audited and queued in the outbox, and access changes reload policies immediately. `Decider` adds account status, effective groups and zone resolution. Slugs are permanent (references use them). Service-account CRUD in core is still to do.
- [x] **Policy engine:** IR types, grant compilation, evaluator, conditions (zone, cidr, time, auth.*, protocol, device), explainer. *Done 2026-12-05 in `internal/authz` (36 fixture cases, ~2.4 µs/decision).*
- [x] Simulator (`core.Simulate`, `POST /access/simulate`, `?dry_run=true` on grants). A cache of each principal's status and groups (30 s TTL) is cleared on every change, and a cross-process change watch polls the newest audit sequence every 5 s. *(2026-12-05)*
- [x] Hash-chained audit log (with `VerifyAudit`, tested against tampering, deletion and 20 concurrent writers) and outbox writer and claimer.
- [x] Outbox dispatcher: routing by topic prefix, exponential backoff, dead-lettering, panic isolation, safe across instances via `SKIP LOCKED`, purging of delivered events. *(2026-12-05)*
- [x] REST API v1 (2026-12-05): users, groups and members, apps (hosts, roles), zones, grants, policies, explain, simulate, service accounts, API keys and audit. Every call is authorized by the engine. `api/openapi.yaml` is checked against the routes by a test. The built-in `latchkey` app has owner, admin, helpdesk and viewer roles, and delegation per object works (for example one group).
- [x] Admin CLI over the REST API (2026-12-05): `login`/`whoami`, `users`, `groups`, `apps`, `zones`, `grant` (with `-zone`, `-for 7d`, `-mfa`, `-deny`, `-dry-run`), `grants`, `policies apply -f [-dry-run]`, `keys`, `sa`, `audit`, remote `explain WHO APP`.
- [x] CLI: `serve` (API, event worker, built-ins, change watch), `health`, `migrate [up|status]`, `admin create-owner` (prints the API key once), `explain`, `version`.
- [x] Dockerfile (distroless, non-root, 29 MB image). Verified in a compose stack that mirrors server-configs: healthy, about 4 MiB RAM at idle, clean shutdown, fails fast on a wrong DB password.

**Acceptance**
- The authz table tests pass (at least 150 cases: deny precedence, boundaries, guardrails, conditions, nesting).
- `explain` output matches golden files.
- Both DB dialects pass the store suite.

## P1: Replace the gate (about 4–5 weeks)
**Tasks**
- [ ] Login pipeline: identify, password, TOTP, passkey, recovery codes, sessions, step-up.
  - [x] *(2026-12-05)* Core authentication: argon2id passwords (64 MiB, at most 4 hashed at once, transparent rehash), NIST-style password policy (a short common-password list for now; TODO: embed the larger breached list), RFC 6238 TOTP with replay protection, 10 single-use recovery codes, throttling per IP+account (hard), per account (soft, at most 60 s, so the owner can't be locked out) and per IP, the same response and timing for unknown users, sessions (7 d absolute / 24 h idle, 30 d with "remember me"), step-up, "sign out everywhere", and revoking all sessions on an admin password reset.
  - [x] *(2026-12-05)* Login web flow: server-rendered pages with no JavaScript and a strict CSP, an encrypted 10-minute flow cookie, double-submit CSRF plus an Origin check, safe redirects (auth host or registered app hosts only), the TOTP step, **admins forced to enroll MFA before getting a session**, recovery codes shown once, step-up re-authentication, sign out, and an account page (password, MFA, recovery codes, sign out everywhere). Admin password setting via API (`PUT /users/{id}/password`), CLI (`users set-password`) and `admin create-owner`.
  - [x] Passkeys *(2026-12-07)* with go-webauthn: usernameless sign-in, add and remove on the account page, `amr` = `swk`/`hwk` (+`mfa` with user verification, so a passkey satisfies the admin MFA rule; admins with a passkey are pointed to it rather than forced into TOTP), clone detection via the signature counter, ceremony state in an encrypted 5-minute cookie, JSON endpoints protected by CSRF header + Origin check. The only script on the pages (`static/passkey.js`, `script-src 'self'`). Admin parity: `GET/DELETE /users/{id}/credentials`, `latch users credentials | remove-credential`. Tested end to end with a software authenticator (`internal/authn/softkey`): sign-in, phishing origin, cloned key, cross-site, removal. **Not yet run in a real browser.**
- [ ] Login web app (SvelteKit, always on) and account self-service (basic).
- [x] Forward-auth endpoint *(2026-12-05)*: app resolved by host, a 302 to sign-in for browsers and 401 for others, a step-up redirect, friendly 403/404 pages with CLI hints, and identity headers (`Remote-User/-Id/-Email/-Name/-Groups/-Roles`, always all set). **Verified behind real Caddy 2.11** with the documented snippet: forged `Remote-*` headers never reach the app, including when Latchkey's value is empty.
- [x] Forward-auth token mode *(2026-12-05)*: `latchkey_token` rules accept API keys as Bearer, or as the Basic password (`docker login`), with a Basic challenge.
- [x] **Route rules** *(2026-12-05)*: `session`/`public`/`latchkey_token`/`app_native`, with the `passthrough` (requires a header or zones) and `upstream_introspect` verifiers. Introspection is cached by credential hash (60 s, or 10 s for failures), fails closed (503) when the app is down, treats unmapped accounts per rule (deny by default), and still enforces grants and account status. Per-rule zones. Every failure is a 401/403, never a redirect. API `GET/PUT /apps/{slug}/route-rules`, CLI `latch apps rules SLUG [-f FILE]`, examples in `examples/route-rules/` (Gitea for gt/tea/git/LFS, and the registry), all tested.
- [ ] Route rules follow-ups: the `latchkey_app_password` verifier (needs per-app app passwords, P2) and "Blocked clients" diagnostics with a one-click rule suggestion (P2).
- [x] OIDC provider *(2026-12-07)* on **zitadel/oidc v3** (chosen over Fosite; ADR-0016 left it open): discovery, `/oauth2/{authorize,token,userinfo,introspect,revoke,end_session,jwks}`, authorization code with PKCE (S256), client secret via basic or post, single-use codes (1 min), opaque access tokens (15 min) and ID tokens signed by the rotating keyring (ES256), `profile`/`email`/`groups` claims (groups = the user's app roles) in the ID token and userinfo, refresh rotation with **reuse detection that revokes the chain**, and access re-checked at every refresh (disabling a user or removing a grant ends refresh). `prompt=none/login` and `max_age` are honoured, step-up rules apply, and users without a grant get `access_denied`. Client management via API `GET/PUT/DELETE /apps/{slug}/oidc`, `POST …/oidc/secret` and CLI `latch apps oidc SLUG -redirect URL` (prints everything to paste into the app). **Verified with real Grafana 13.3.2** (Generic OAuth, PKCE): a user with the admin grant became Grafana Admin through the `groups` claim; a user without a grant was refused.
- [ ] OIDC follow-ups: client credentials for service accounts, the device grant, back-channel logout, ending the Latchkey session on RP-initiated logout (today it revokes the app's tokens only), pairwise `sub`, and the OpenID conformance suite run.
- [x] Console MVP *(2026-12-07)*, a **separate static container** (`console/`, SvelteKit 3 + Svelte 5, ~56 KB gzipped JS, served by Caddy as non-root on a read-only filesystem). Screens: Home (stats, needs-attention list, readable activity), Access (groups/people × services matrix, grant dialog with **live who-gains/loses preview**, block, remove, "why?" explainer), People (search, add with groups and starting password, detail with status, groups, sign-in methods and password reset), Groups (members with optional expiry), Services (add, addresses, roles, sign-in setup for the Caddy gate and OIDC with copyable settings, route rules), Activity. Phone layout. The API accepts the browser session for the console (CSRF token from `/me` plus a same-origin check). **Verified in real Chrome** (`make e2e`, `e2e/console.test.mjs`): owner sign-in with forced MFA enrollment, every console flow, and passkey add and sign-in via Chrome's virtual authenticator.
- [ ] **Admins must use MFA** (ADR-0016): interactive access to `latchkey:*` requires MFA and the login flow forces enrollment. A guardrail shipped by default.
- [ ] Throttling and lockout, CSRF, security headers.
- [ ] Prometheus metrics and health endpoints.
- [ ] Docker image and compose example.

**Acceptance**
- The OIDC conformance suite passes (Basic and Config OP profiles).
- An integration stack (Caddy, whoami, Grafana, Gitea) proves login, gating, deny and step-up.
- The resource budgets in [02](02-architecture.md) are met.
- `gt auth login`, `gt` API calls, `git clone/push` over HTTPS and `docker login` all work against gated apps with no extra app objects.
- Can run in place of Authentik on the home server for all 12 forward-auth services and the OIDC apps.

## 0.2.0 (2026-12-08): design pass and profile photos
- [x] Console and sign-in pages redesigned in an Apple-style system: system font, spacing scale, grouped inset lists, translucent sidebar with colour-tile icons, rounded line-icon set, sheets, segmented controls, dark mode, phone layout (no sideways scrolling, checked in the browser test).
- [x] Full names (first and last) and **profile photos**: uploads are cropped, resized to 256×256 and re-encoded, which drops metadata. API `GET/PUT/DELETE /users/{id}/avatar`, CLI `latch users avatar USER -f photo.jpg`, console, and self-service on the account page. Initials on a per-person colour when there is no photo.

## P2: Make it easy (about 3–4 weeks)
- [ ] Blueprint engine, the built-in blueprints, and the 3-step add-app wizard with setup snippets.
- [ ] Access profiles (linked and copied) and invite templates with invite links and QR codes.
- [ ] **Per-app identity:** templates, overrides, skeleton uniqueness, reservations, tombstones, rename rules, the self-service rename UI.
- [ ] App access rules (zones, MFA, passkey for admins) and grant expiry.
- [ ] YAML `plan`/`apply`/`export`, managed-by locks and the drift view.
- [ ] Docker label discovery: a **firm requirement** (ADR-0016), read-only through a socket proxy.
- [ ] SMTP email transport (moved earlier: the owner will configure SMTP): invites, self-service recovery, security alerts.
- [ ] Delegated admin (scoped `latchkey:*` policies), API keys and service-account UI.
- [ ] Device authorization grant.

**Acceptance**
- A new forward-auth service is added in 60 seconds or less through the UI.
- The rename hijack test suite passes (confusables, tombstones, cooldown).
- Importing the current Authentik setup yields a working config.

## P3: LDAP (about 2–3 weeks)
- [ ] LDAP server (gldap) with LDAPS/StartTLS, per-app service binds, virtual DIT, filter evaluation, paging.
- [ ] User bind through the per-app username, app passwords, mfa_policy, shared throttling.
- [ ] POSIX attributes allocator (optional).
- [ ] Jellyfin blueprint over LDAP, and a setup snippet.
- [ ] Security events feed and alert webhooks.

**Acceptance**
- Jellyfin logs in as `sachin-acharya`, which maps to the global user `sachin`.
- `ldapsearch` from app A can't see app B's subtree.
- Enumeration timing tests pass.

## P4: Provisioning and JIT (about 3 weeks)
- [ ] SCIM client worker, the per-object state view, the "sync now" button, quirks.
- [ ] Access requests and approvals, time-boxed elevation, break-glass.
- [ ] IAM roles and token exchange (RFC 8693, assume-role).
- [ ] Device registration and the `device.registered` condition.
- [ ] Concurrent session limits and admin impersonation (with an audit banner).

**Acceptance**
- The SCIM validator passes against a mock SP.
- Revoking a grant deactivates the remote account within 1 minute.
- An elevation expires automatically and the token is no longer usable.

## P5: SAML and governance (about 3 weeks)
- [ ] SAML IdP (crewjam/saml): metadata import, signed assertions, NameID options, IdP-initiated sign-in.
- [ ] Access reviews (campaigns, re-certify or revoke) and the unused-access report.
- [ ] HA readiness: LISTEN/NOTIFY cache bus, leader-elected workers, docs.
- [ ] SMTP mail transport: magic links, self-service recovery, notifications (can be pulled earlier when SMTP is available).

**Acceptance**
- SAML login works with Grafana SAML and with a SAML test SP.
- The signature-wrapping regression tests pass.
- Two nodes behind Caddy pass the integration suite.

## P6: Ecosystem and advanced (ongoing)
Upstream federation (OIDC, SAML, social), **account linking only** (ADR-0016), and external LDAP/AD as a user source · Authentik/Keycloak importers (moved from P2) · RADIUS server (optional module: per-user Wi-Fi/VPN) · CAS (optional) · CEL conditions and claim mappers · PAR, DPoP, RAR, dynamic client registration · mTLS and client-certificate posture · ACL export to Headscale/Tailscale · Terraform/OpenTofu provider · GraphQL read layer (if the admin panel needs it) · realm UI (multi-tenant) · i18n.

## Cross-cutting definition of done (every phase)
- **CLI parity (owner requirement):** every REST API capability also has a `latch` command (tables by default, `--json` for scripts, usernames and slugs accepted in place of IDs), so the console is never required. The console stays a first-class UI on the same API. Covered by `cmd/latch/cli_test.go`, which drives the CLI against a real server.
- The OpenAPI spec is updated and linted.
- Audit events are emitted for every mutation.
- Docs are updated in `docs/`.
- Tests cover authz decisions for any new enforcement point.
- No regression in the performance budget (CI benchmark).

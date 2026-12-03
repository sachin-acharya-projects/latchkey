# NetGuard — Assistant Project Context

> Temporary assistant-only memory branch: application-context/memory.
> Never merge this branch into main. Delete it only after the user confirms the application is complete.
> User-facing documentation and accepted decisions belong on main, not only here.

## Project identity and working rules
- Repository: https://github.com/sachin-acharya-projects/netguard (private).
- Product: self-hosted identity, authentication, federation and authorization platform for the user's homelab.
- User asked to work directly in this repository.
- Preserve context across conversation changes by updating this file and main docs.
- Distinguish user-stated requirements, accepted decisions, assistant proposals and unresolved assumptions.
- When a decision is finalized, update user-facing docs/ADRs on main and this memory branch.
- Do not start implementation until the critical scope, security, protocol roles, authorization semantics and technical foundation are agreed.

## User's stated product intent
- Replace or substantially improve the current Authentik experience; user finds Authentik hard to configure and operate.
- User is open to forking an existing provider or implementing from scratch. No base/fork decision has been made.
- Clean, simple, understandable dashboard UX. Avoid cramped screens and too many controls/information in small viewspaces.
- Reduce setup steps for users, groups, policies, applications and service access.
- Repeated operations should be expressible through reusable templates/presets.
- One centralized identity and access authority sitting above the user's services.
- Users, groups, policies, fine-grained control over resources/actions, reusable permissions and maintainable access management.
- API-first: administrative functions must work through an API. REST or GraphQL may power a future complete admin panel.
- The identity application's own admin console and the separate Homelab Control Panel dashboard are different products.
- Admin console must be optional/disableable to reduce storage/resource use. Required login, consent, recovery and account-security flows remain part of identity runtime.
- User explicitly expanded scope: broad support for OAuth and SSO protocols, with AWS-like clean management.
- Treat 'every protocol' as a broad compatibility ambition. Define exact protocol roles/profiles and don't claim literal coverage of proprietary/obsolete/unsafe variants.

## Related repositories
- home-server-configuration: https://github.com/sachin-acharya-projects/home-server-configuration — actual homelab deployment and integration source.
- oauth-services: https://github.com/sachin-acharya-projects/oauth-services — user's prior OAuth/OIDC implementation, reference only.
- simple-oauth-backend: https://github.com/sachin-acharya-projects/simple-oauth-backend — user's prior OAuth backend, reference only.
- homelab-control-panel: https://github.com/sachin-acharya-projects/homelab-control-panel — planning and access-control ideas. User said suggestions only, not hard requirements. Do not conflate with NetGuard.

## Confirmed homelab integration facts from home-server-configuration
- Docker Compose based deployment on a Debian minimal/no-GUI home server.
- Caddy uses caddy-docker-proxy labels and a shared Caddyfile snippet for Authentik forward-auth.
- Protected services opt in using caddy.import: authentik-auth.
- Caddy calls Authentik's embedded outpost; the current snippet copies X-Authentik identity headers.
- Authentik supports a domain-level provider for broad access and per-application providers for restricted service access.
- Caddy and services use proxy_net; other named networks include app_net, db_net, monitoring_net and auth_net.
- PostgreSQL is already a shared homelab service.
- Caddy is built with caddy-docker-proxy and Cloudflare DNS plugin.
- Native OIDC is separately configured for services such as Portainer and Jellyfin's SSO plugin.
- Some services intentionally bypass browser forward-auth because machine clients need native protocol auth (example S3-compatible endpoint).
- Deployment currently stages Authentik startup/configuration separately from adding Caddy protection labels.
- Tailscale is used for private access; public exposure is deliberate and limited.
- Keep mandatory service count and resource use low. Do not require Docker socket access for NetGuard.

## Homelab Control Panel planning ideas (suggestions only)
- AWS IAM-inspired principals, groups, roles, policies, resources, actions, default deny and real enforcement.
- Hiding a service in a portal is not enforcement; access must be enforced by Caddy or the service itself.
- The separate control-panel plan previously recommended keeping Authentik. That recommendation does not bind NetGuard; NetGuard is explicitly exploring replacing Authentik.
- User explicitly warned not to treat the control-panel ideas as fixed requirements.

## User's professional/technical context relevant to collaboration
- User is an experienced software engineer with broad backend/frontend and distributed systems exposure.
- Prefers practical, project-first design, detailed architecture/docs and phased implementation tasks.
- Prefers clean, premium, spacious UI; dislikes cramped, sharp, generic or AI-looking interfaces.
- Homelab is resource-constrained; keep runtime operationally simple.
- User expects direct repository work and durable documentation rather than relying on chat memory.

## User requirements versus assistant proposals
User requirements:
- Central homelab identity/IAM, simple UX, templates, group-based and fine-grained authorization, API-first, optional admin console, broad OAuth/SSO interoperability, AWS-inspired management, Caddy integration.
- User supplied repositories as context, not necessarily implementation dependencies.
Assistant proposals only; not yet user-approved:
- Modular monolith.
- Go runtime candidate.
- PostgreSQL candidate (strongly fits existing environment but still needs confirmation).
- ORY Fosite candidate for OAuth/OIDC mechanics.
- Casbin versus a small domain-owned RBAC evaluator.
- REST/JSON + OpenAPI first, GraphQL later if needed.
- OIDC Code + PKCE as first protocol slice, then Caddy, SAML and additional protocols.
- Default deny, initial RBAC/scoped grants, explicit resource inheritance.
- No mandatory Redis or microservices initially.
- Separate optional admin console from required identity pages.
- Reuse maintained protocol libraries; never write crypto primitives or complex protocol parsers from scratch.
- Greenfield vs fork remains unresolved.

## Broad protocol families to investigate
- OAuth 2.0 authorization server, resource-server/token validation, introspection and revocation.
- OAuth profiles/extensions: Authorization Code + PKCE, Client Credentials, refresh rotation, Device Authorization, Token Exchange, PAR, JAR, JARM, DPoP, mTLS, Private Key JWT, JWT/SAML bearer assertions, CIBA, Rich Authorization Requests and Dynamic Client Registration where justified.
- OIDC Core, Discovery, JWKS, UserInfo, standard scopes/claims, logout/session management, pairwise subjects and upstream OIDC brokering.
- SAML 2.0 IdP and SP/broker roles, metadata, bindings, signed assertions and logout.
- LDAP/LDAPS directory server and upstream directory connector.
- SCIM 2.0 provisioning.
- RADIUS authentication server/proxy.
- Kerberos feasibility (separate KDC/trust concern; LDAP is not Kerberos).
- CAS and WS-Federation legacy compatibility.
- Caddy forward-auth.
- For every protocol, identify provider vs consumer/client vs broker vs provisioning vs enforcement role.
- Maintain a capability matrix with exact profile, status, test evidence and limitations.
- OAuth security baseline follows current BCP RFC 9700: exact redirect URIs, PKCE, strong state/nonce, no open redirects, avoid implicit/password grants, refresh rotation or sender constraint, DPoP/mTLS when justified.

## AWS-inspired administration model
- Concepts: principals, resources, actions, policies, roles, grants/attachments, conditions, decisions and audit.
- Potential conceptual navigation: Overview; Identity; Groups; Access Management; Resources; Applications & Clients; Federation; Provisioning; Security; Audit; Templates; Settings.
- Start from user intent (e.g. grant group read-only access to selected services), not raw policy JSON.
- Templates should create ordinary editable/auditable domain objects and support preview, validation and idempotent application.
- Important distinctions: authentication != authorization; OAuth scopes/OIDC claims != resource permissions; groups reduce repeated grants; protocol client != protected resource; Caddy gate != native app authorization.
- Authorization semantics still open: explicit deny, policy combination/precedence, condition support/trusted context, role assumption, resource inheritance, emergency/break-glass access.

## Current main branch documentation
- README.md
- docs/PRODUCT.md
- docs/ARCHITECTURE.md
- docs/AUTHORIZATION.md
- docs/PROTOCOLS.md
- docs/PROTOCOL-COVERAGE.md
- docs/ADMINISTRATION-MODEL.md
- docs/INTEGRATION.md
- docs/SECURITY.md
- docs/ROADMAP.md
- docs/adr/0001-foundation-and-runtime-boundaries.md
- Main currently has initial product and architecture proposals. Do not mistake every proposed technology/sequence for user-approved fact.

## Critical open questions — resolve with user
1. Audience: owner only, family/guests, or broader multi-user/multi-organization? Is multi-tenancy explicitly out of scope?
2. Local identity source: should NetGuard own all human users, or support external source-of-truth directories from day one?
3. Federation: should NetGuard both issue identities and consume/broker upstream OIDC/SAML providers (Google, GitHub, Microsoft, other providers)? Which are actually needed?
4. Protocol meaning: should every feasible protocol be both provider and consumer where standards permit, or only roles required by real apps/devices? Identify non-negotiable launch protocols.
5. Launch integrations: which current services must work first (e.g. Portainer, Jellyfin, Grafana, Gitea, Caddy-protected generic web apps)?
6. Caddy enforcement: is hostname-level access the initial target, with path/API/action-level authorization later?
7. Resource registry: manual registration, Caddy labels/discovery, config import, or a combination? Should Caddy labels only reference a NetGuard resource/policy, or should NetGuard manage generated proxy config?
8. Authorization semantics: explicit deny in v1? conditions/ABAC? role assumption? nested groups? temporary grants? approvals? resource inheritance?
9. Authentication: password + TOTP + passkeys? Are passkeys mandatory/preferred? Is MFA mandatory for administrators?
10. Recovery: what email/SMTP or out-of-band recovery is available on the homelab? Should the product work without email?
11. Admin console packaging: separate container, separate repository/client, or bundled build artifact excluded in API-only mode?
12. Technology: Go, TypeScript/Node, Rust, Python, or decide after a focused spike? User's existing projects use several languages.
13. Database: confirm PostgreSQL because it is already available, or allow SQLite for lightweight/single-node installs?
14. Directory/network protocols: any actual LDAP, RADIUS, Kerberos, VPN, Wi-Fi, router or NAS use cases required in first release?
15. Availability: single home-server instance only, or eventual HA/replication/backup failover?
16. Migration: must NetGuard import Authentik users/groups/apps/providers/policies/sessions, or is a clean migration/reconfiguration acceptable? Existing sessions likely cannot be migrated.
17. Resource budget: what RAM/CPU/storage limits should NetGuard meet on the server?
18. Fork strategy: is a provider fork acceptable if it best meets compatibility/maintenance needs, or is owning a clean domain model more important?

## Collaboration constraints
- Work directly in NetGuard.
- Main branch: all user-facing documentation, requirements, finalized decisions and ADRs.
- application-context/memory branch: assistant-only project context. Keep independent, never merge, remove only after user confirms completion.
- Never put canonical user-facing docs only on memory branch.
- When a decision is reached, update main and memory branch.
- Before repository writes, verify current branch and existing file SHA. After writes, verify files/tree.
- No implementation until core scope, protocol roles, threat model, authorization semantics and technical foundation are agreed.
- Be explicit about assumptions; ask the user to decide unresolved high-impact questions rather than silently assuming.

## 10. User answers captured 2026-12-03

### Audience and product distribution
- Initial deployment is the user's personal homelab.
- People using it: owner, friends, family and guests. It protects resources from unauthorized guests/visitors who may reach a domain.
- Product may later be open-source (most likely) or closed-source; design for whoever installs it, not only the author's household.
- No current multi-tenancy requirement was stated.

### Identity authority
- NetGuard holds identities and is the authoritative source of truth for local users and authorization.
- Google/GitHub/Microsoft login may be added as a convenient way to authenticate/confirm an existing NetGuard identity, not replace the authoritative local identity.
- External identity brokering is Phase 2, complementing the user's separate OAuth/SSO backend.

### Protocol direction — IMPORTANT unresolved contradiction
- User says Phase 1 is "only consumes external identities", then clarifies Phase 1 should support protocols used by self-hosted apps to take in SSO. Those are opposite directions:
  - NetGuard consumes upstream identity: acts as OIDC RP / SAML SP / broker.
  - Applications consume SSO from NetGuard: NetGuard acts as OIDC OP / OAuth authorization server / SAML IdP.
- Do not silently assume. Ask which role they intend for Phase 1, or whether they want both. Their local identity authority statement is compatible with NetGuard issuing identities to apps, but they explicitly said phase 1 "only consumes external identities" and phase 2 "will also issue identities". This needs direct confirmation.
- Phase 1 scope is narrowed to protocols actually required by the user's self-hosted applications, rather than implementing every identity protocol.
- Phase 2: external identity brokering (Google/GitHub/Microsoft) and broader protocol capabilities.
- Initial integration shortlist: Caddy forward-auth, Portainer OIDC, Jellyfin SSO plugin, Grafana OIDC, Gitea OIDC, generic OIDC, generic SAML if required. Verify exact app/plugin versions and actual protocol role before claiming compatibility.
- LDAP/LDAPS, SCIM, RADIUS, Kerberos, CAS and WS-Federation are not phase 1 requirements without an immediate consumer.
- Long-term goal remains broad protocol compatibility, with honest profile matrix.

### Authorization
- User explicitly accepts full-on capability target: RBAC, resource/action permissions, ABAC/context conditions, time-limited grants, MFA-aware decisions, explicit deny, role assumption, resource inheritance, emergency/break-glass access.
- Need design constrained typed policy model; avoid arbitrary unsafe policy scripting.
- Common UI must remain intent-based, templates and presets.

### Service discovery / Caddy
- Docker-label-based service discovery/registration is a required direction to design.
- Manual resource registration via API or admin console is also required.
- Caddy remains managed via Docker Compose/config by user; NetGuard must not manage/rewrite Caddy config in initial scope.
- Discovery must not grant permissions. Discovered service is a resource candidate, default-deny until explicit access grants.
- Docker socket access is not assumed; investigate scoped read-only socket proxy or external discovery agent. Define reconciliation, ownership, deletion and conflict behavior.

### Integrations and authentication
- User accepted initial integration shortlist: Caddy, Portainer, Jellyfin, Grafana, Gitea, generic OIDC/SAML.
- Passwords, passkeys/WebAuthn, TOTP, recovery codes, session/device management accepted.
- Passkeys first-class/preferred.
- Administrator accounts must require MFA.
- SMTP will be configured for email delivery/recovery.
- Bitwarden/Vaultwarden should receive first-class support/consideration because user's password manager is already among homelab services. Exact purpose is not specified; ask whether this means OIDC SSO, passkey integration, autofill compatibility, admin secret integration, etc. Do not assume it is an identity provider or credential backend.

### Admin console packaging
- API + identity runtime: one container.
- Admin console: separate container, static frontend.
- Console can be removed cleanly once user's separate Homelab Control Panel consumes the API.
- MinIO exists but is not necessarily required; prefer simple static web server container behind Caddy unless object storage offers a concrete benefit.

### Technology and database
- User chooses between Go and Rust, but has not decided which. Compare existing IAM/provider libraries and ecosystem; don't assume Go.
- PostgreSQL preferred.
- SQLite must be supported.
- If no database is configured, automatically use SQLite.
- If PostgreSQL is explicitly configured but unavailable, fail startup/readiness. Never silently fall back to SQLite.
- Application/domain behavior must be DB-independent, with both backends tested.
- Consider SQL portability carefully: migrations, locking, JSON, indexes, transactions, concurrency.
- User did not explicitly decide if SQLite is for production single-node or dev-only; ask if it matters to operational design.

### Migration
- No Authentik or Keycloak migration required for the user's own initial deployment.
- Authentik/Keycloak migration tooling is Phase 2 for other installers/users.
- No migration of existing user sessions is assumed.

### Decisions recorded in main docs
- PRODUCT.md: audience, identity authority, protocol phases, authentication, Bitwarden/Vaultwarden consideration, console packaging, database behavior, migration.
- PROTOCOLS.md and PROTOCOL-COVERAGE.md: Phase 1 actual app integration focus, Phase 2 broker, role contradiction explicitly open.
- ARCHITECTURE.md: runtime and console container separation, DB behavior, Caddy config ownership.
- INTEGRATION.md: Caddy label discovery + manual registration, integration shortlist, Bitwarden open requirement.
- SECURITY.md: mandatory admin MFA, passkeys, SMTP, safe discovery and DB fail-closed.
- ADMINISTRATION-MODEL.md: full authorization capability requirement.
- ROADMAP.md and README.md: updated user scope.

## 11. Remaining questions after user answers

1. **Critical Phase 1 protocol role:** Does NetGuard issue SSO identities/tokens to Portainer/Jellyfin/Grafana/Gitea/etc (OIDC OP/SAML IdP), consume an upstream IdP for its own login (OIDC RP/SAML SP), or both? The user's phrases conflict. This is the single highest-impact question.
2. **Bitwarden/Vaultwarden first-class support:** What exact capability is intended? OIDC SSO login to Vaultwarden, passkey/WebAuthn compatibility, integration with browser extension, secret retrieval, or something else? Vaultwarden's supported auth model must be verified before design.
3. **SQLite expectations:** Full supported production backend or lightweight/dev fallback only? User says "support SQLite" and auto-select when no DB config; exact production guarantee unclear.
4. **Language:** Go or Rust. Need comparative assessment based on provider libraries, SAML ecosystem, WebAuthn, OIDC, database portability, memory footprint and maintenance.
5. **MFA assurance policy:** Admin MFA required (decided); whether every admin action requires step-up MFA and how remembered devices work remains open.
6. **Service discovery implementation boundary:** Docker labels are required direction, but should discovery be in-process read-only Docker API, separate agent, or external watcher? Do not mount full Docker socket casually.
7. **Multi-tenancy:** no current need; can explicitly defer.
8. **Resource/CPU budget:** not quantified yet; benchmark on the user's Debian laptop server once implementation candidate exists.
9. **Authorization semantics:** broad capability requirement accepted, but exact v1 semantics and policy precedence still need ADR/design.

## 12. Assistant response principles for this project
- Don't repeat answered questions.
- Ask one or two high-impact questions at a time rather than overwhelming user with all remaining details.
- Explain why a question changes architecture.
- Do not prematurely declare planning complete.
- The protocol direction contradiction must be resolved before choosing a base provider/library or designing first protocol flows.

## 13. User resolved identity direction and Vaultwarden intent (2026-12-03)

### Identity direction — authoritative, supersedes earlier ambiguity
- NetGuard owns local identities and is the authoritative source of truth for local users, credentials/authenticators, groups, memberships and authorization.
- Phase 1 is issuer-first: NetGuard authenticates users locally and issues identities/protocol artifacts to relying applications.
- Applications inside or outside the user's homelab can integrate NetGuard as their authentication provider. Custom apps (explicit example: Melora) should use standard interoperable OAuth/OIDC endpoints rather than bespoke coupling.
- Phase 1 includes OAuth 2.0 Authorization Server / OIDC Provider (OP), SAML 2.0 IdP where required by actual target apps, and Caddy forward-auth for generic web services.
- NetGuard also has its own local login experience for administrators and users.
- External social sign-in (Google/GitHub/Microsoft) is a later convenience for authenticating an existing NetGuard identity; it does not replace NetGuard's authority.
- Phase 2 adds upstream identity brokering/account linking and broader protocol interoperability.
- User explicitly corrected the earlier "Phase 1 consumes external identities" statement as a misunderstanding. That earlier statement is superseded; do not ask the issuer-vs-consumer question again.

### Vaultwarden
- User did not intend Vaultwarden to be coupled to NetGuard's credential storage.
- Vaultwarden should be treated as a normal protected service/SSO integration target, included in first-class compatibility consideration because it is already in the user's services.
- NetGuard's objective is SSO to hosted services, including Vaultwarden where its actual deployment/plugin/product capabilities support it.
- Do not promise Vaultwarden SSO without verifying its supported mechanism, licensing and configuration. Do not treat Vaultwarden as an identity source or credential backend.

### Main documentation updated
- PRODUCT.md: issuer-first direction and Vaultwarden treatment.
- PROTOCOLS.md: Phase 1 issuer role and Phase 2 broker role; previous ambiguity superseded.
- PROTOCOL-COVERAGE.md: Phase 1 OIDC/OAuth AS, SAML IdP, Caddy, Jellyfin and Vaultwarden target.
- INTEGRATION.md: issuer-first custom-app integration and Vaultwarden as protected service.
- ROADMAP.md: identity direction resolution.

## 14. Technical foundation evaluation (2026-12-03)

### Provisional recommendation, NOT final technology decision
- Prefer Go over Rust for the initial NetGuard implementation due to the current integrated IAM and OAuth/OIDC ecosystem. This is an ecosystem/maintenance recommendation, not performance or inherent security superiority.
- Use a modular monolith for API + identity runtime; optional admin console remains a separate static frontend container.
- Do not wholesale-fork Casdoor yet. Casdoor is the leading fork candidate; compare a focused Casdoor forkability spike against a greenfield Go vertical slice.
- NetGuard must own its domain model: identity, credentials, groups, membership, resources, clients, policies, grants, audit. Protocol libraries are adapters, not source of truth.
- Never implement OAuth/OIDC, crypto, WebAuthn or SAML primitives from scratch.

### Candidate findings
- Casdoor: Go, Apache-2.0, active, broad OAuth/OIDC, SAML, CAS, LDAP, RADIUS, SCIM, WebAuthn, TOTP/MFA, Casbin permissions, PostgreSQL/SQLite, REST API and React UI. Best fork candidate. Concerns: large integration/dependency surface, broad user model, startup subsystem composition, bundled frontend serving, Casbin configuration complexity, SAML/WebAuthn dependency review and actual SQLite parity. Inspected go.mod currently pins go-webauthn v0.10.2. Need code spike and SBOM.
- Keycloak: Java, Apache-2.0, mature OIDC/SAML/federation and rich Authorization Services. Benchmark only; admin complexity, Java footprint and no SQLite production support make it a poor fork.
- ZITADEL: Go, AGPL-3.0, modern OIDC/SAML/passkeys/API/audit. Reference only; AGPL and organization/project-oriented architecture, PostgreSQL/CockroachDB assumptions conflict with uncertainty of distribution and SQLite.
- Kanidm: Rust, MPL-2.0, security-focused directory, OIDC, LDAP, RADIUS, WebAuthn/RBAC. Reference only; no SAML IdP in current feature matrix and data/deployment model mismatch.
- Ory Kratos/Hydra/Keto: Go, Apache-2.0, useful clean separation of identity, OAuth/OIDC and authorization. Full stack is multiple services, Hydra delegates user login/consent and does not own identity; use as component architecture/library reference, not deploy all as separate NetGuard services.
- Pocket ID: Go, BSD-2-Clause, good passkey-first homelab UX and OIDC reference, not full IAM.
- NazoAuth: Rust, AGPL-3.0, pre-1.0 (v0.4.1 observed), reports OpenID certification and advanced OAuth/FAPI. Monitor only; licensing and PostgreSQL/Valkey dependencies, maturity concerns.

### Go library shortlist — candidates only
- ORY Fosite for OAuth 2.0/OIDC AS; framework, not a complete identity provider.
- zitadel/oidc as alternative OIDC OP implementation; evaluate maintenance and conformance.
- go-webauthn/webauthn for WebAuthn/passkeys.
- SAML candidates: Casdoor's integration, russellhaering/gosaml2, crewjam/saml; do not assume complete secure IdP behavior. Must validate SAML IdP signing/assertions/metadata/logout against actual SPs and review XML signature protections.
- JOSE/JWT: go-jose or equivalent maintained implementation.
- Authorization: NetGuard-owned typed policy evaluator; evaluate Casbin/Cedar concepts. Avoid exposing arbitrary scripts.
- Persistence: database/sql plus explicit migrations and parity tests for Postgres/SQLite.

### Forkability spike
Casdoor spike:
- API/runtime builds without bundled console assets; separate static console deployment works.
- Local users, groups, passkeys, MFA and admin MFA.
- OIDC Code+PKCE and client credentials; SAML SP consumes assertion.
- Caddy forward-auth real protected service.
- Postgres and SQLite migrations/core tests.
- Document model changes, startup subsystems, dependency tree, license/SBOM, security advisories, build image and resource use, fork delta and upstream maintenance burden.

Greenfield Go spike:
- Create local user/passkey; mandatory admin MFA.
- OIDC Code+PKCE, discovery, JWKS, client credentials, refresh rotation, revocation and session invalidation.
- One SAML SP integration using candidate IdP.
- Caddy forward-auth.
- Same persistence contract tested against PostgreSQL and SQLite.
- Record protocol features requiring custom work.

No parallel full production implementations. Time-box spikes and select using evidence.

### Main docs updated
- docs/TECHNICAL-FOUNDATION-EVALUATION.md
- docs/adr/0002-technical-foundation-evaluation.md (proposed ADR, not final decision)

### Remaining technical decisions
- Casdoor fork vs greenfield Go.
- Fosite vs zitadel/oidc.
- SAML IdP library and exact target SP interoperability.
- Authorization evaluator vs Casbin/Cedar.
- Migration/query strategy for DB parity.
- SQLite production guarantee and tests.
- Docker-label discovery boundary (read-only socket proxy vs external agent).
- Actual protocol profiles per service/plugin.
- Single process inside the one API/runtime container is recommended but not yet explicitly confirmed.

### Important collaboration note
The user accepted the recommendation to proceed with the technical foundation evaluation. Do not ask the user to choose Go/Rust or fork/greenfield yet; first complete the technical evaluation and propose the next evidence-based decision.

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
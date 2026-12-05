# ADR-0016: Product scope decisions (owner answers, 2026-12-05)
**Context.** The owner answered a set of scope questions in a separate planning conversation (with ChatGPT, exported to `Design_NetGuard_Identity_Provider.md`). This record captures the answers that bind Latchkey, and how that conversation's suggestions were weighed against the design already built here.

## Decided by the owner
| Topic | Decision | Effect on Latchkey |
|---|---|---|
| Audience | The owner's homelab first (family, friends, guests; it also protects against anyone who reaches the domain). **Likely open-sourced later**, so "who uses it" is whoever installs it. | Docs and defaults stay general rather than homelab-specific. A licence must be chosen before publishing (open). |
| Identity authority | **Latchkey is the authoritative source of every identity.** It issues identities to apps (OIDC/OAuth, SAML, forward-auth, …), including the owner's own projects (e.g. Melora), through standard OIDC discovery with no SDK. | Matches the existing design. |
| Social login | Google/GitHub/Microsoft can be used later **only to sign in to an existing Latchkey account** (account linking). They never become the source of identity. | P6 federation: linking only. No automatic account creation unless an admin explicitly enables it per provider. |
| Protocols | "Every identity protocol" (OAuth 2.0, OIDC, SAML, LDAP, SCIM, …) is the long-term goal. **Phase 1 = what the owner's self-hosted apps use for SSO.** | P1: forward-auth + OIDC. LDAP, SCIM and SAML follow (P3–P5). Added as optional later modules: **RADIUS** (Wi-Fi/VPN per-user login) and **CAS**. Kerberos and WS-Federation are out of scope until a real app needs them. |
| Authorization | Full capabilities (RBAC, resources/actions, conditions, explicit deny, temporary grants, role assumption, …). | Matches the statement engine (ADR-0008), with simple grants as the everyday interface. |
| Admin MFA | **Admins must use MFA.** | Built in from P1: interactive access to the admin app (`latchkey:*`) requires MFA (step-up). API keys are separate non-interactive credentials, governed by their owner, scopes and expiry. |
| Passkeys | First-class, preferred method. | P1. |
| Service discovery | Registering services from Docker labels is close to a hard requirement; manual registration through the API/console must also work. Caddy stays managed by Docker Compose (config-driven). | P2, firm requirement. Read-only, through a socket proxy, never the raw Docker socket. |
| Admin console | **Separate container** from the API + identity runtime, so it can be dropped once the external admin panel exists. | ADR-0005 amended: the runtime no longer embeds the dashboard. |
| Database | Postgres or SQLite. **With no database configured, use SQLite automatically.** | Implemented: `LATCH_DATA_DIR` (image: `/var/lib/latchkey`, a volume). |
| Email | SMTP will be configured. | Email transport moves earlier (P2), so recovery, invites and alerts work by email. |
| Migration | No migration needed for the owner. Importers from Authentik/Keycloak come later, for other users. | Authentik importer moved from P2 to P6. |
| Vaultwarden | No special coupling. It is just another protected app. | Blueprint only. |

## Suggestions from that conversation not adopted, and why
- **Forking Casdoor.** It would mean inheriting its data model, Casbin permission model and dense admin UI, the kind of complexity this project exists to avoid. The core (policy engine, store, API, authentication) is already built and tested on Latchkey's own model. Reconsider only if a protocol proves unexpectedly hard.
- **Casbin as the authorization engine.** Latchkey's engine already does deny precedence, boundaries, guardrails, conditions and explanations at about 2.4 µs per decision. Casbin adds a dependency without a needed capability.
- **"RBAC first, ABAC later".** The owner asked for full capabilities. The engine provides them underneath, and simple grants stay the everyday interface.
- **Fosite instead of zitadel/oidc.** Both are viable. The choice is made when building OIDC, by running the OpenID conformance suite.

## Adopted from that conversation
- Licence review of every dependency, and resource measurement, as acceptance criteria (added to docs/15).
- Protocol coverage list extended (RADIUS, CAS as optional modules).

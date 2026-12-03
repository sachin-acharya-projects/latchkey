# ADR 0001: Foundation and Runtime Boundaries

- Status: Proposed
- Date: 2026-12-03

## Context

NetGuard is intended to replace the identity/access role currently played by Authentik in a homelab while providing a simpler administration model and first-class API. The repository is empty. Requirements include OIDC applications, Caddy forward auth, groups, reusable roles, resource-scoped authorization, templates and an optional administrator console. It must be practical on a small home server.

## Decisions proposed

### 1. Purpose-designed identity system; do not fork a complete provider by default

A full provider fork inherits its domain model, configuration model, release cadence and operational assumptions. NetGuard's differentiator is a coherent identity/authorization model and API, not merely a new UI.

Study Authentik, Keycloak, ZITADEL, Kanidm and ORY. Reuse mature libraries for standards-critical protocol handling. Revisit a provider fork if a technical spike shows that building the required runtime safely is disproportionate.

### 2. Modular monolith first

One runtime and one PostgreSQL database. Explicit modules and domain boundaries. No microservices or mandatory Redis initially.

### 3. Optional administrator console

Login, consent, recovery and account-security pages remain part of the runtime. The administrator console is a separately buildable/deployable client of the admin API. API-only mode omits its assets/routes without changing identity or API behavior.

### 4. API-first, REST first

REST/JSON with OpenAPI is the first administration contract. GraphQL may later be added as another transport over the same application services. The console is not the source of business logic.

### 5. RBAC and scoped grants first

Users/groups receive reusable roles scoped to resources. Default deny. Resource inheritance is explicit. ABAC, deny rules, approvals and temporary access are deferred.

### 6. Preserve protocol interoperability

OIDC Authorization Code + PKCE is the initial native application integration. Caddy forward auth is a separate adapter. OAuth scopes are distinct from resource permissions.

## Technology candidates

Go runtime, ORY Fosite for OAuth2/OIDC protocol mechanics, PostgreSQL persistence, and Casbin versus a small domain-owned RBAC evaluator.

No candidate is final until a spike validates maintenance, compatibility, storage, security semantics and resource use.

## Consequences

Benefits: domain ownership, API-only deployment, independent Caddy/native OIDC integrations, small operational footprint, templates/group grants.

Costs: NetGuard must implement identity lifecycle, authentication UX, sessions, client management and provider-specific OIDC behavior. Security and conformance work is substantial. Upstream library limitations and real-client compatibility must be tracked.

## Reconsider when

A protocol library cannot safely support required behavior; a maintained provider can be wrapped without inheriting unwanted UX/domain complexity; multi-instance requirements emerge; or measured resource use contradicts the proposed runtime.

## Addendum: broadened protocol and management scope (2026-12-03)

The product requirement is broad OAuth/SSO/federation interoperability, not OIDC-only support. The protocol plan now includes OAuth 2.0 extensions, OIDC, SAML 2.0, LDAP/LDAPS, SCIM, RADIUS and evaluated Kerberos/CAS/WS-Federation compatibility. Exact provider/client/broker roles and support profiles are tracked in `docs/PROTOCOL-COVERAGE.md`. "Every protocol" remains an ambition bounded by standards, security and practical interoperability; it is not a claim of literal support for every proprietary or unsafe mechanism.

The management experience should borrow AWS IAM's useful resource/principal/policy organization while remaining much simpler. See `docs/ADMINISTRATION-MODEL.md`. Explicit deny, policy precedence, conditions, role assumption and inheritance remain undecided.

These are product-scope updates from the user; language, protocol libraries, fork strategy, database and initial implementation sequence remain proposals pending investigation and user confirmation.

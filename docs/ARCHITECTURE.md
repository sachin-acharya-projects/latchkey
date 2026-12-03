# System Architecture

## Direction

Start with a modular monolith: one deployable identity service, one PostgreSQL database, and explicit internal module boundaries.

Do not begin with microservices. Authentication, sessions, authorization, keys and audit data have strong consistency and security boundaries. Splitting them prematurely increases operational complexity.

The service exposes public protocol endpoints, user-facing authentication pages, administrative APIs, authorization decisions, integration endpoints, and health/readiness endpoints.

## Logical components

- Identity: users, profiles, credentials, authenticators, account state.
- Authentication: login, password verification, passkeys, MFA and authentication assurance.
- Session: browser sessions, refresh-token families, expiry and revocation.
- OAuth/OIDC: clients, authorization, consent, codes, tokens, discovery, JWKS, UserInfo, introspection and logout.
- Groups: memberships and service accounts.
- Authorization: resources, actions, permissions, roles, grants, evaluation and explanations.
- Templates: reusable setup recipes.
- Integrations: Caddy forward auth, OIDC metadata and future adapters.
- Audit: security and administrative event recording.
- API: versioned REST/JSON initially.
- Persistence: repositories, migrations and database constraints.
- Cryptography: key lifecycle and secret handling.

## Runtime topology

    Browser / API Client
             |
       NetGuard Runtime
       |       |       |
     User   Protocol  Admin API
    Pages     APIs      |
       |       |        |
       +--- Domain Services ---+
       | Identity / Auth       |
       | Session / OAuth       |
       | Groups / Authorization|
       | Templates / Audit     |
       +----------+------------+
                  |
              PostgreSQL

    Optional clients:
      Admin Console ---> Admin API
      Caddy -----------> Forward-auth endpoint
      Services --------> OIDC / OAuth / decision API

## Suggested source boundaries

    cmd/netguard/
    internal/app/
    internal/identity/
    internal/authentication/
    internal/session/
    internal/oauth/
    internal/clients/
    internal/groups/
    internal/authorization/
    internal/templates/
    internal/integrations/forwardauth/
    internal/integrations/oidc/
    internal/audit/
    internal/api/public/
    internal/api/admin/
    internal/persistence/
    internal/cryptography/
    internal/config/
    internal/observability/
    web/auth/
    web/admin/
    docs/

Domain packages must not depend on HTTP handlers or database implementation details. Keep boundaries useful, not ceremonial.

## Persistence and infrastructure

PostgreSQL is the authoritative store for identity, credentials metadata, groups, memberships, clients, grants, policies, sessions, OAuth artifacts, key metadata, templates and audit events.

Redis is not required initially. Add it only for a measured need such as distributed ephemeral state or coordinated rate limiting. Security decisions must not silently depend on an optional cache.

Use migrations from the beginning. Store signing private keys outside the source tree, container image and ordinary environment dumps. Document backup and recovery of database and key material.

Start with a small internal worker for cleanup and expiry. Expired credentials and sessions must still be rejected synchronously; correctness cannot depend on a scheduled job running on time.

## API-first contract

REST/JSON under /api/v1 is the first administrative contract. Publish OpenAPI, consistent pagination and errors, idempotency for retry-sensitive mutations, optimistic concurrency for sensitive edits, and explicit permission checks on every administrative endpoint.

GraphQL may later be added as another transport over the same application services. It must not become a second business-logic implementation.

The optional console must use the same API available to other trusted clients.

## Deployment profiles

Full: identity runtime, required authentication pages, APIs, and optional console assets.

API-only: identity runtime, required authentication pages, APIs and integrations, without administrator console assets or routes.

Disabling the console must not disable interactive authentication.

## Failure behavior

- Database unavailable: fail closed; readiness reports not ready.
- Authorization evaluator error: deny.
- Invalid client or redirect: reject before redirecting.
- Key rotation failure: retain currently valid key; never generate ephemeral keys per restart.
- Optional console failure: must not affect authentication or APIs.
- Optional cache failure: safely fall back or deny.
- Audit failure on sensitive administrative mutations: fail rather than silently lose the audit trail.

## Technology candidates

Go is the preferred runtime candidate for a small infrastructure service. ORY Fosite is a candidate for OAuth/OIDC mechanics, not a complete identity provider. Evaluate Casbin against a small domain-owned RBAC evaluator. PostgreSQL first; no multi-database abstraction without a real requirement.

## Invariants

1. One authoritative identity store.
2. NetGuard never copies user passwords to downstream services.
3. Authorization defaults to deny.
4. Authentication is not equivalent to resource authorization.
5. API works without the administrator console.
6. Protocol libraries do not own the NetGuard domain model.
7. Decisions are explainable and auditable.
8. Caddy is an adapter, not a hard dependency.
9. Untrusted request headers are never proof of identity.
10. No custom cryptographic primitives or unreviewed OAuth extensions.

## Protocol modularity

The runtime must support protocol-specific modules over shared identity, session, federation and authorization services. OAuth/OIDC, SAML, LDAP, SCIM, RADIUS and Kerberos have different protocol and operational boundaries; do not force them into one generic handler or the OAuth module.

Optional protocol adapters should be independently configurable so an installation can disable unused capabilities and reduce attack surface/resource use. The required identity runtime and the optional administrator console remain separate concerns.


## Confirmed deployment boundaries (2026-12-03)

- One API + identity runtime container.
- A separate optional administrator-console container serving a static frontend.
- The console communicates with the versioned API and can be removed without affecting authentication or protocol endpoints.
- The existing Caddy deployment remains independently managed through Docker Compose. NetGuard does not manage or rewrite Caddy configuration in the initial scope.
- MinIO is available but is not a mandatory console hosting dependency; a small static web server container is the simpler default.
- PostgreSQL is preferred when explicitly configured; SQLite is supported and selected automatically only when no database backend is configured.
- A configured-but-unavailable PostgreSQL connection must fail startup/readiness rather than silently creating/using a new SQLite database.
- Persistence/domain behavior must be database-neutral and tested against both supported engines.

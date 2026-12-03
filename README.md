# NetGuard

A lightweight, API-first identity and access management system for self-hosted infrastructure.

NetGuard is intended to be the central identity, authentication, and authorization authority for a homelab and its connected services. It should be powerful internally but straightforward to operate.

## Principles

- API-first: all administrative capabilities are available without the administrator console.
- Identity is central: users, credentials, groups, memberships, sessions and service identities have one authority.
- Authorization is explicit: default deny, reusable roles, resource-scoped grants and explainable decisions.
- Simple by default: guided workflows and templates for common tasks; advanced controls remain available.
- Integration-friendly: OIDC/OAuth 2.0, Caddy-compatible forward auth and service-specific adapters.
- Modular deployment: the identity runtime works without the optional administrator console.
- Small footprint: one deployable service and PostgreSQL initially; no mandatory Redis or microservices.
- Security first: no custom cryptography or home-grown OAuth protocol implementation.

## Scope boundary

NetGuard is not a homelab portal, Docker control panel, monitoring system or reverse proxy. Those systems can consume its API.

Required login, consent, recovery and account-security pages are part of the identity runtime. The optional administrator console is a separate client/build artifact and may be omitted from an API-only installation.

## Initial technical direction

- Modular monolith.
- Go is the preferred language candidate.
- PostgreSQL as the initial database.
- Evaluate ORY Fosite for OAuth/OIDC protocol handling.
- Evaluate Casbin against a domain-owned RBAC evaluator.
- Keep domain models independent of protocol and policy-engine libraries.

These are proposed directions, not irreversible technology commitments.

## Documentation

- Product vision: docs/PRODUCT.md
- Architecture: docs/ARCHITECTURE.md
- Identity and authorization: docs/AUTHORIZATION.md
- Protocol requirements: docs/PROTOCOLS.md
- Service integration: docs/INTEGRATION.md
- Security requirements: docs/SECURITY.md
- Roadmap: docs/ROADMAP.md
- ADR 0001: docs/adr/0001-foundation-and-runtime-boundaries.md

## Status

Architecture and discovery. No production implementation or security guarantees are implied yet.

## Broader interoperability

NetGuard's long-term goal is broad OAuth 2.0, OpenID Connect, SAML 2.0, directory, provisioning and network-authentication interoperability, with legacy federation evaluated as needed. It is designed as an IAM platform with AWS-inspired resource/principal/policy management, not merely an OIDC server. See docs/PROTOCOLS.md and docs/PROTOCOL-COVERAGE.md.


## Initial deployment decisions (2026-12-03)

The initial target is a personal homelab used by the owner, friends, family and guests, while keeping NetGuard reusable for other installers. NetGuard owns local identities and authorization. Phase 1 targets only the SSO integrations required by the user's self-hosted services; broader external identity brokering and Authentik/Keycloak migration are Phase 2 capabilities.

The API + identity runtime and optional administrator console are separate containers. Caddy remains managed through the user's Docker Compose configuration. PostgreSQL is preferred; SQLite is supported and selected automatically only when no database is configured. See the product, architecture, protocol and integration documentation for details.

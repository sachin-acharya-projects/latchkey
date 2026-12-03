# ADR 0002: Technical foundation evaluation strategy

- **Status:** Proposed; no implementation foundation selected
- **Date:** 2026-12-03
- **Decision owners:** NetGuard project

## Context

NetGuard requires an authoritative local identity provider with OAuth 2.0/OIDC issuance, SAML IdP capability where needed, passkeys and MFA, full authorization, API-first management, PostgreSQL and SQLite support, and an optional separately deployed static admin console.

The project may be open- or closed-source. The implementation should avoid unnecessary protocol reimplementation and should remain lightweight enough for a single homelab server.

## Provisional direction

1. Evaluate Go as the preferred implementation language because of the current ecosystem of integrated IAM products and protocol libraries.
2. Use a modular monolith for the API and identity runtime.
3. Keep the optional admin console as a separate static frontend deployment.
4. Treat Casdoor as the leading fork candidate, but do not fork until a focused source, license, dependency, schema and packaging spike is complete.
5. Compare the Casdoor spike against a greenfield Go vertical slice using established OAuth/OIDC and WebAuthn libraries and an evaluated SAML IdP implementation.
6. Keep NetGuard's domain model and authorization semantics independent of any protocol library or candidate product.

## Why not select a base now?

Casdoor is functionally close and permissively licensed, but its broad feature surface, current domain model, dependency footprint, admin console packaging and authorization semantics may make a wholesale fork expensive.

Keycloak is a strong protocol and authorization benchmark but has a larger operational and UX footprint. ZITADEL's AGPL license and product model are less aligned with the project's undecided distribution model. Ory's open-source components are powerful but split across independently operated services. Kanidm is a useful Rust reference but does not meet all current protocol and authorization needs. Pocket ID is a useful UX reference but not a full IAM base.

Rust has promising WebAuthn and emerging OAuth/OIDC work, but the current integrated provider and SAML IdP ecosystem is less mature for this product's combined requirements. Go is therefore the provisional practical preference.

## Consequences

- No production code or dependency choice is authorized by this ADR alone.
- The next work item is a time-boxed comparative spike, not parallel full implementations.
- Protocol conformance, real application interoperability, security/dependency review, database parity and deployment measurements are mandatory selection evidence.
- Revisit this ADR and create a final implementation ADR after the spike.

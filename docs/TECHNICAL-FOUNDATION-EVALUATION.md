# Technical Foundation Evaluation

**Status:** Investigation in progress; no implementation foundation selected  
**Updated:** 2026-12-03

## Executive recommendation

The strongest current direction is:

1. **Prefer Go over Rust for the first implementation**, based on the breadth and maturity of the identity-provider ecosystem available today, not runtime performance.
2. **Use a modular monolith** for the API and identity runtime. Keep the administrator console as a separately buildable/deployable static frontend.
3. **Do not commit to a wholesale fork yet.** Casdoor is the strongest fork candidate and should be the first codebase subjected to a focused forkability spike. In parallel, prototype a small greenfield Go vertical slice using established OAuth/OIDC and WebAuthn libraries.
4. Keep NetGuard's identity, authorization, resource, policy and integration domain model under NetGuard's ownership. Protocol libraries are replaceable adapters, not the source of truth.
5. Do not implement OAuth/OIDC, cryptography, WebAuthn or SAML primitives from scratch.

This is a provisional technical direction, not an approved technology ADR. The fork decision depends on code review, protocol tests, dependency/security review, schema fit, and the cost of separating the admin UI.

## 1. Evaluation criteria

Candidates are judged against NetGuard's actual requirements:

- Authoritative local identities, credentials, groups and memberships.
- Phase 1 issuer role: OAuth 2.0 Authorization Server, OIDC Provider, SAML IdP where needed, and Caddy forward-auth.
- Passkeys as a first-class authentication method, TOTP, recovery codes and mandatory administrator MFA.
- Full authorization capability: RBAC, resource/action permissions, ABAC/context, time bounds, explicit deny, inheritance, role assumption and break-glass.
- API-first administration and standard application integration, including custom apps such as Melora.
- PostgreSQL and SQLite support, with SQLite selected only when no database is configured.
- API/runtime in one container; optional static admin console in a separate container.
- Simple homelab deployment, low mandatory service count and no mandatory Redis/Kubernetes.
- Permissive licensing preferred because the project may be open- or closed-source.
- A maintainable codebase that can be substantially simplified without carrying an enormous upstream fork delta.

Protocol support is not treated as a checkbox. We must verify the precise role, flow, profile, security properties, conformance evidence and interoperability of each implementation.

## 2. Product candidates

### 2.1 Casdoor — strongest fork candidate

Repository: https://github.com/casdoor/casdoor  
Documentation: https://casdoor.ai/docs/overview/  
License: Apache-2.0  
Primary language: Go; React frontend.

**Why it is relevant**

Casdoor is unusually close to NetGuard's broad functional scope:
- OAuth 2.0 / OIDC provider.
- SAML 2.0 IdP and CAS.
- LDAP and RADIUS server capabilities.
- SCIM-related functionality.
- WebAuthn/passkeys and TOTP/MFA.
- Users, groups, roles and permissions.
- Casbin-backed ACL/RBAC/ABAC-style authorization models and an enforcement API.
- PostgreSQL and SQLite support.
- REST API and a React admin console.

The official installation guide describes a Go/Beego/XORM backend and React/Vite frontend. The backend serves the built frontend in its default production arrangement. A separate static console deployment is technically possible, but requires an explicit packaging/build change and an API-only runtime mode.

The project is active and has frequent tagged releases. The repository metadata observed during this evaluation showed v4.33.0 published 2026-12-01. This is a useful maintenance signal, not a quality or security guarantee.

**Concerns from initial source inspection**

- The user model is broad and overloaded with many profile, identity, provider and product-specific fields. NetGuard wants a smaller, explicit domain model.
- The codebase includes a very broad integration surface (cloud providers, payments, messaging, face recognition, MCP/agent features, and many external providers). Much of this is outside NetGuard's Phase 1 scope and can increase dependency footprint and review burden.
- The current application composes many subsystems and background jobs in its startup path. We need to understand what can be disabled cleanly.
- The current UI is React-based and its repository README describes a newer shadcn/ui + Tailwind frontend, but the existing information architecture and workflows still need a hands-on UX audit against NetGuard's desired simpler experience.
- Its default architecture serves the frontend from the backend process, unlike NetGuard's desired separate console container.
- Its permission model is flexible, but Casbin model/adapter configuration can expose complexity to administrators. The docs describe model-specific adapters and warn that incompatible models sharing a policy table conflict.
- The permission documentation describes expiry processing with a periodic job and notes that expiry can be delayed by up to one minute. NetGuard needs precise, testable time-bound grant semantics.
- The inspected go.mod pins github.com/go-webauthn/webauthn v0.10.2, while the package has newer releases. This is not proof of a vulnerability, but it is a dependency upgrade and compatibility review item.
- Supporting both PostgreSQL and SQLite in Casdoor's documentation does not prove that every feature, migration and concurrency behavior is equivalent on both engines.

**Assessment**

Casdoor offers the shortest path to a broad feature baseline, and its Apache-2.0 license is compatible with either open- or closed-source distribution subject to preserving required notices and reviewing all third-party dependencies. But a fork could become a permanent maintenance burden if NetGuard must replace its domain model, authorization UX, frontend packaging and many subsystems.

It is the first fork candidate to investigate, not yet the selected base.

### 2.2 Keycloak — completeness and authorization benchmark

Repository: https://github.com/keycloak/keycloak  
Documentation: https://www.keycloak.org/documentation  
License: Apache-2.0  
Primary language: Java.

**Strengths**
- Mature OAuth 2.0/OIDC and SAML ecosystem.
- Extensive identity brokering and federation.
- Fine-grained Authorization Services with resource servers, resources, scopes, policies and permissions.
- Supports RBAC, ABAC, user-based, context-based, time-based and rule-based policy types.
- Has PAP/PDP/PEP concepts and REST APIs for resource and permission management.
- Large ecosystem and long operational history.

**Weaknesses for NetGuard**
- The product's configuration model and administrative workflows are exactly the sort of complexity NetGuard is intended to reduce.
- Java runtime and operational footprint are less aligned with the desired lightweight homelab deployment.
- NetGuard's desired domain model and optional independent console would require substantial customization.
- SQLite is not a supported production database target for Keycloak.
- Forking Keycloak to radically simplify its management model is likely to create a large, difficult-to-maintain delta.

**Assessment**

Do not fork Keycloak as the default plan. Use it as a reference for authorization concepts, protocol interoperability and test cases.

### 2.3 ZITADEL — modern identity architecture reference

Repository: https://github.com/zitadel/zitadel  
Documentation: https://zitadel.com/docs  
License observed in repository metadata: AGPL-3.0  
Primary language: Go.

**Strengths**
- Modern Go identity platform.
- OIDC/OAuth and SAML IdP.
- Passkeys, MFA, audit history, APIs and role assignments.
- Strong developer-oriented integration model.

**Weaknesses for NetGuard**
- AGPL-3.0 creates additional obligations for a modified network-accessible product. This is undesirable while the eventual distribution model is undecided.
- Its organization/project/grant concepts are designed for a broader multi-organization identity platform.
- Its role assignments are useful, but they are not a direct replacement for the full resource/action/condition authorization model NetGuard wants.
- PostgreSQL/CockroachDB-oriented architecture does not meet the SQLite fallback requirement.
- A wholesale fork would mean inheriting a large identity platform and its product direction.

**Assessment**

Use as an architecture and API design reference, not the preferred fork.

### 2.4 Kanidm — Rust and operational simplicity reference

Repository: https://github.com/kanidm/kanidm  
Documentation: https://kanidm.github.io/kanidm/stable/  
License: MPL-2.0  
Primary language: Rust.

**Strengths**
- Rust implementation with a security- and simplicity-oriented identity model.
- OIDC, LDAP/LDAPS, RADIUS, WebAuthn and RBAC features.
- Strong directory and Unix identity use cases.

**Weaknesses for NetGuard**
- Its supported-feature matrix does not list SAML IdP support.
- Its authorization model is not the full policy engine NetGuard requires.
- It is a directory/identity platform with its own architectural assumptions, not a drop-in base for NetGuard's desired IAM product.
- Database and deployment model do not match the explicit PostgreSQL + SQLite requirement.

**Assessment**

Use as a Rust engineering and security reference. Do not fork as the default foundation.

### 2.5 Ory — protocol and domain-boundary reference

Repositories:
- https://github.com/ory/kratos
- https://github.com/ory/hydra
- https://github.com/ory/keto

License: Apache-2.0 for the open-source components.  
Primary language: Go.

**Strengths**
- Kratos: identity, credentials, sessions, registration, recovery and MFA.
- Hydra: OAuth 2.0 Authorization Server and OIDC Provider.
- Keto: relationship-based authorization, with RBAC/ABAC patterns.
- Clear separation of authentication, token issuance and authorization.
- API-first and composable.

**Weaknesses for NetGuard**
- The components are separate servers with independent configuration and lifecycle.
- A fully self-hosted product using all of them increases operational complexity.
- Hydra deliberately does not own user accounts and delegates login/consent to an application.
- Building the unified domain model and clean admin experience remains NetGuard's responsibility.
- Some enterprise SSO/federation features are commercially licensed rather than part of the Apache-licensed OSS core; verify exact feature boundaries before relying on them.

**Assessment**

Do not deploy the complete Ory stack as NetGuard's runtime. Reuse its architectural boundaries and evaluate its Go libraries where appropriate.

### 2.6 Pocket ID — passkey-first UX reference

Repository: https://github.com/pocket-id/pocket-id  
Documentation: https://pocket-id.org/docs  
License: BSD-2-Clause  
Primary language: Go.

**Strengths**
- Focused OIDC provider for homelabs.
- Passkey-first, simple user onboarding.
- Groups and API-driven user management.
- A useful reference for low-friction user and passkey experiences.

**Weaknesses**
- Not a full IAM authorization system.
- No SAML IdP equivalent for NetGuard's broader target.
- Does not provide the desired rich resource/action/policy model.

**Assessment**

Use as a UX reference, not as the product foundation.

### 2.7 NazoAuth — emerging Rust protocol implementation to monitor

Repository: https://github.com/nazozero/NazoAuth  
License: AGPL-3.0-or-later  
Primary language: Rust.

The project reports OpenID certification and a broad set of modern OAuth/FAPI features. However, its current release line is pre-0.5, its own documentation warns about compatibility changes, its current deployment adapters require PostgreSQL and Valkey, and its license is AGPL.

**Assessment**

Monitor its protocol implementation and conformance evidence. Do not base NetGuard on it at this stage.

## 3. Fork versus greenfield

### Option A — fork Casdoor and simplify

Advantages:
- Existing identity and account flows.
- Existing protocol implementations.
- Existing user/group/role/permission concepts.
- Existing React console and REST API.
- PostgreSQL and SQLite support.
- Apache-2.0 license.

Costs:
- Need to remove or isolate many unrelated integrations.
- Need to reshape user and authorization models.
- Need to redesign the management experience.
- Need to split the console build from the backend runtime.
- Need to upgrade and audit critical protocol dependencies.
- Need a deliberate upstream update strategy.
- Must keep a software bill of materials and review all third-party licenses.

### Option B — greenfield Go modular monolith using maintained libraries

Advantages:
- NetGuard owns its domain model from the first migration.
- Simple and explicit identity, resource, policy and grant concepts.
- Clean separation between protocol adapters and product behavior.
- Easier to implement API-only runtime and optional static console.
- No unrelated product features or inherited UX.
- Permissive libraries can be selected individually.

Costs:
- More implementation work.
- OAuth/OIDC storage, consent, login/session integration and protocol lifecycle must be assembled correctly.
- SAML IdP support requires careful library and conformance evaluation.
- Need more security testing and interoperability work before production.

### Current recommendation

**Do not fork the whole Casdoor product yet.** Run a focused comparison:
1. A Casdoor branch/spike that demonstrates the amount of code needed to remove its console from the runtime, replace its user and authorization concepts, and support NetGuard's deployment boundaries.
2. A small greenfield Go vertical slice using a mature OAuth/OIDC server library, WebAuthn library and an evaluated SAML IdP implementation.

The spike should be time-boxed and must not become the beginning of two competing production implementations.

Choose the foundation based on actual engineering evidence, not feature-count marketing.

## 4. Go versus Rust

### Go

Relevant ecosystem:
- ORY Fosite: extensible OAuth 2.0/OIDC framework. It supplies protocol handlers but expects the application to implement storage, identity/session behavior and parts of the OIDC product semantics.
- ZITADEL OIDC Go SDK: client and server (OP) packages; useful alternative for an OIDC provider vertical slice. Its repository notes limited availability for feature reviews, which must be considered.
- go-webauthn/webauthn: established WebAuthn/passkey backend library with conformance-oriented implementation.
- crewjam/saml and related Go SAML libraries: support varies; some IdP helpers are explicitly rudimentary or partial. SAML must be separately evaluated rather than assumed solved by choosing Go.
- Casdoor itself demonstrates an integrated Go IAM application with PostgreSQL/SQLite and broad protocol support.

Advantages:
- More mature complete IAM products to study or fork.
- More options for assembling OAuth/OIDC provider behavior.
- Straightforward single-binary distribution and low-friction container deployment.
- Strong standard library and HTTP ecosystem.

Risks:
- Library APIs and feature completeness vary.
- Fosite is a framework, not a complete identity provider.
- SAML IdP implementation still needs careful validation.
- Go does not eliminate the need for protocol security expertise.

### Rust

Relevant ecosystem:
- openidconnect is a strong typed OIDC library, but its own documentation explicitly says it does not implement a complete OIDC Provider.
- webauthn-rs provides a mature WebAuthn relying-party implementation and is a strong passkey option.
- samael provides SAML 2.0 parsing and IdP/SP features but describes itself as work in progress.
- Newer pure-Rust SAML projects are emerging, but they need maturity and security evaluation.
- NazoAuth shows that a certified Rust OAuth/OIDC provider is possible, but it is too early and has license/deployment trade-offs for NetGuard.

Advantages:
- Strong type system and memory-safety properties.
- Good async and performance characteristics.
- Good WebAuthn ecosystem.
- Attractive for security-sensitive systems when the library ecosystem meets requirements.

Risks:
- Fewer mature, integrated IAM products suitable for a fork.
- Fewer mature options for a complete issuer-side OAuth/OIDC + SAML stack.
- More protocol assembly and validation work.
- The performance advantage is not meaningful for the expected home-server workload.

### Language recommendation

**Go is the practical choice for NetGuard's first implementation.**

This is an ecosystem and maintainability decision, not a claim that Go is inherently more secure or faster than Rust. NetGuard's hard problem is identity and authorization correctness, not raw throughput.

Rust remains technically viable, and should be reconsidered if a mature, permissively licensed protocol foundation emerges or if a concrete component benefits from Rust.

## 5. Proposed Go protocol/library evaluation shortlist

These are candidates for a proof of concept, not approved dependencies.

| Concern | Candidate | Evaluation notes |
|---|---|---|
| OAuth 2.0 / OIDC OP | ORY Fosite | Strong protocol framework; requires NetGuard-owned storage, identity and session integration |
| OIDC OP alternative | zitadel/oidc | Explicit OP package; evaluate supported profiles, feature maintenance and conformance |
| WebAuthn | go-webauthn/webauthn | Test passkey registration, discoverable credentials, user verification, backup state and recovery |
| SAML 2.0 IdP | Casdoor implementation / gosaml2 / crewjam/saml | No library should be selected without a working SP interoperability matrix and XML signature/security review |
| Authorization | NetGuard-owned typed evaluator; evaluate Casbin/Cedar concepts | Do not expose arbitrary executable policy scripts as the default administration model |
| JWT/JWK | go-jose or another maintained JOSE implementation | Validate key rotation, algorithm allowlists, kid, JWKS publication and verification behavior |
| Password hashing | Argon2id implementation from a maintained Go cryptography library | Tune parameters against the actual home server and document upgrade strategy |
| Database | database/sql + explicit migrations | Test the same repository contract against PostgreSQL and SQLite; do not rely on ORM portability claims alone |

Important: a protocol library is not a certification. NetGuard must run relevant conformance suites and real integration tests before claiming compatibility.

## 6. Proposed runtime boundaries

The product should be a modular monolith with these internal modules:

- Identity: users, credentials, authenticators, groups, memberships and lifecycle.
- Authentication: password, passkey, TOTP, recovery, MFA assurance and sessions.
- OAuth/OIDC issuer: clients, grants, consent, authorization codes, tokens, revocation, discovery and JWKS.
- SAML IdP: service-provider registrations, metadata, signing/encryption certificates, assertions and logout.
- Authorization: principals, roles, policies, resources, actions, conditions, evaluation and explanations.
- Applications/resources: service registry, client registrations and protocol-specific configuration.
- Integration: Caddy forward-auth contract, Docker-label discovery input, email/SMTP and future federation.
- Administration API: versioned REST endpoints, validation, audit and OpenAPI.
- Audit/security: security events, administrative changes, key lifecycle and suspicious activity.

The modules may run in one process and one container. They should communicate through explicit application interfaces, not through cross-module SQL queries or shared mutable model structs.

The optional console is a separate static build. It calls the same versioned REST API as any future Homelab Control Panel.

### Storage boundary

- PostgreSQL when explicitly configured.
- SQLite when no database backend is configured.
- A configured but unreachable PostgreSQL instance must fail closed; never silently create/use a SQLite identity store.
- Keep domain behavior database-neutral.
- Test migrations, transactions, uniqueness, concurrency, time-bound grants, key/session state and query behavior on both engines.
- Do not assume every database supports the same locking and JSON behavior.

### Runtime dependency policy

- No mandatory Redis/Valkey for the initial single-instance deployment.
- Persist security-critical authorization state, refresh token state, signing-key metadata, sessions and audit data according to explicit retention and revocation requirements.
- If distributed coordination later requires a cache/queue, make it an optional capability with a documented consistency model.
- No Docker socket access in the identity runtime by default. Service discovery should be an isolated read-only component or narrowly scoped agent.

## 7. Forkability spike acceptance criteria

### Casdoor spike
- Build and run API/runtime with console assets absent.
- Serve the console as a separate static deployment.
- Prove local users, groups, passkeys, MFA and administrator MFA behavior.
- Demonstrate OIDC authorization code + PKCE and client credentials.
- Demonstrate a SAML SP successfully consuming a NetGuard/Casdoor IdP assertion.
- Demonstrate Caddy forward-auth with a real protected test service.
- Test PostgreSQL and SQLite migrations and core operations.
- Identify all required code changes to user, group, role, resource, policy and grant concepts.
- Generate an SBOM; review licenses, critical dependencies, WebAuthn and SAML packages.
- Run static analysis, dependency vulnerability scanning and existing project test suites.
- Measure idle and peak memory, startup time and container image size on the target class of hardware.
- Estimate the size and ongoing maintenance burden of the fork delta.

### Greenfield Go spike
- Create a local user and enroll a passkey.
- Enforce MFA for an administrator.
- Complete OIDC Authorization Code + PKCE with a real relying party.
- Publish discovery and JWKS endpoints.
- Support a client credentials flow for machine-to-machine integration.
- Demonstrate refresh rotation, revocation and logout/session invalidation.
- Demonstrate one SAML SP integration using an issuer implementation candidate.
- Demonstrate Caddy forward-auth.
- Run the same persistence tests against PostgreSQL and SQLite.
- Document which features required custom protocol work versus library integration.

### Selection rule
Do not select the fork solely because its demo works. Select it only if:
- protocol behavior is verifiable,
- the license is acceptable,
- the core domain model can be made clean,
- the admin console can be independently packaged,
- database requirements are met,
- the fork delta is maintainable,
- and the security/dependency review is acceptable.

## 8. Open technical decisions

These remain unresolved and must not be represented as accepted facts:

1. Casdoor fork versus greenfield Go.
2. Fosite versus zitadel/oidc for the OAuth/OIDC issuer.
3. SAML IdP implementation/library and interoperability profile.
4. Authorization engine implementation: NetGuard-owned evaluator versus adapting Casbin/Cedar or another engine.
5. Database migration tool and query strategy for SQLite/PostgreSQL parity.
6. Whether SQLite is a fully supported production single-node database (the user has confirmed support and automatic selection when no DB is configured; operational guarantees still need explicit tests).
7. Docker-label discovery architecture: scoped Docker API proxy, external watcher or separate discovery agent.
8. Exact OIDC/SAML flows and compatibility profiles required by each target service/plugin.
9. Whether the API and identity runtime should be one process with multiple internal modules or separate processes within one container. The user has decided one container, but process boundaries are not yet specified.

## 9. Sources

Primary project documentation and source repositories reviewed:

- Casdoor overview: https://casdoor.ai/docs/overview/
- Casdoor installation/database support: https://casdoor.ai/docs/basic/server-installation/
- Casdoor permissions: https://casdoor.ai/docs/permission/permission-configuration/
- Casdoor repository: https://github.com/casdoor/casdoor
- Keycloak Authorization Services: https://www.keycloak.org/docs/latest/authorization_services/
- ZITADEL docs: https://zitadel.com/docs
- Kanidm supported features: https://kanidm.github.io/kanidm/stable/supported_features.html
- Ory architecture: https://www.ory.com/docs/products/products-overview
- Ory open-source components: https://www.ory.com/docs/oss/getting-started
- Pocket ID: https://pocket-id.org/docs/introduction
- NazoAuth: https://github.com/nazozero/NazoAuth
- Fosite: https://github.com/ory/fosite
- ZITADEL OIDC Go SDK: https://github.com/zitadel/oidc
- Go WebAuthn: https://github.com/go-webauthn/webauthn
- Rust OIDC library: https://docs.rs/openidconnect/latest/openidconnect/
- Rust WebAuthn: https://docs.rs/webauthn-rs/latest/webauthn_rs/
- Rust SAML: https://github.com/njaremko/samael

This evaluation is a point-in-time investigation. Recheck versions, licenses, feature matrices, security advisories and upstream maintenance before adopting dependencies.

# Product Vision and Scope

## Vision

NetGuard is a central identity and access management authority for self-hosted infrastructure. It provides one coherent place to manage people, credentials, groups, service identities, application integrations and access decisions.

The administrator should spend time describing access intent, not learning the internal wiring of an identity platform.

## Problems to solve

1. Identity and access configuration is scattered across services.
2. Common tasks require too many independent objects and repetitive bindings.
3. Permission changes are difficult to reason about and audit.
4. Services support different authentication mechanisms.
5. The control plane needs a stable API independent of any UI.
6. A homelab should not need a large collection of always-running services for centralized identity.

## Outcomes

An administrator can create and disable users, organize groups, create reusable roles, register services and OIDC clients, grant scoped access, apply templates, inspect effective permissions, simulate decisions, revoke sessions, and review audit history. All operations are available through the API.

## In scope

- Identity lifecycle and account security.
- Local authentication and OIDC identity provider.
- OAuth 2.0 clients and service identities.
- Groups, roles, permissions, resources, grants and policies.
- Central authorization decision API.
- Caddy forward-auth integration.
- API-first administration.
- Required login, consent, recovery and account-security pages.
- Optional administrator console.
- Audit events and explainable decisions.

## Not an initial goal

- Enterprise workforce IAM or multi-tenant SaaS.
- Full LDAP/Active Directory replacement.
- SAML identity provider.
- Device management or privileged session recording.
- General-purpose workflow automation.
- Docker orchestration or service lifecycle management.
- A homelab portal or monitoring dashboard.
- Arbitrary executable policy scripts.

## Two distinct interfaces

### Identity-facing runtime (required)

Login, logout, OIDC authorization and consent, MFA/passkey challenge, account recovery, authenticator management, session management, and minimal error pages. These remain available when the administrator console is disabled.

### Administrator console (optional)

A client of the admin API for users, groups, roles, services, policies, templates, effective access, authorization simulation, audit exploration and settings. It must be independently buildable and deployable.

A future homelab control panel is another API client. It is not this console and is outside the initial scope of this repository.

## UX principles

- One primary task per screen or focused flow.
- Progressive disclosure: common choices first, advanced controls on demand.
- Use plain language, not protocol jargon.
- Templates create ordinary editable and auditable records.
- Preview consequences before broad grants.
- Show effective access and explain decisions.
- Avoid dense tables as the default interaction.
- Responsive layouts remain usable in narrow viewports.
- No hidden or duplicate sources of truth.

## Templates

Templates are versioned setup recipes, not a second policy engine. They may create or reuse groups, roles, resources, grants and optional authentication requirements.

Applying a template must produce normal first-class records that remain editable and auditable without the template. Support preview, validation and safe idempotent application.

Initial examples: full administrator, family member, guest, media viewer, monitoring viewer, infrastructure operator and restricted service account. Never silently grant wildcard or administrative access.

## Success criteria

1. A standards-compliant OIDC service can authenticate users.
2. Caddy can protect a service using NetGuard forward auth.
3. Access is granted to groups through reusable roles.
4. Adding a group member grants the group's effective permissions without per-service user bindings.
5. Unmatched requests are denied.
6. An administrator can explain an access decision.
7. User, group, client and policy administration works with the console absent.
8. Core operation does not require Redis or multiple deployed services.

## Product character: AWS-inspired IAM management

NetGuard should borrow the useful organizational clarity of AWS IAM/Console without cloning AWS or inheriting its enterprise complexity.

Core concepts:
- Principals: users, groups, service identities and federated identities.
- Resources: applications, services, APIs and protected resource hierarchies.
- Actions: named capabilities on resources.
- Policies: reusable, reviewable statements of access intent.
- Roles: reusable permission bundles assigned to or assumed by principals under defined rules.
- Grants/attachments: relationships attaching roles or policies to principals and resource scopes.
- Conditions: contextual restrictions only when trusted attributes and semantics are defined.
- Decisions: allow/deny with matched grant/policy provenance and a safe explanation.

Do not copy AWS evaluation semantics blindly. Explicit deny, role assumption, policy precedence, conditions and resource inheritance require deliberate decisions. Default deny remains mandatory.

### Protocol breadth

NetGuard is a broad IAM and federation platform, not merely an OIDC issuer. Long-term interoperability targets include OAuth 2.0/OIDC, SAML 2.0, LDAP/LDAPS, SCIM 2.0, RADIUS and evaluated Kerberos/CAS/WS-Federation compatibility. It should also be able to consume upstream identity providers where feasible. Exact roles and profiles are tracked in docs/PROTOCOL-COVERAGE.md.


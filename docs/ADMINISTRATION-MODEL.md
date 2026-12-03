# Administration and IAM Management Model

## Goal

Provide AWS-IAM-inspired organization and clarity without reproducing AWS's complexity. Administrators should reason about principals, resources, actions, roles, policies and decisions while NetGuard handles the bindings and protocol details.

## Conceptual resource areas

- Overview
- Identity: users, service identities, authenticators and sessions
- Groups
- Access management: roles, policies, grants and permission sets
- Resources: applications, services, APIs and resource hierarchy
- Applications and clients: OAuth/OIDC clients, SAML service providers and protocol registrations
- Federation: upstream identity providers, brokers and directory connections
- Provisioning: SCIM and directory synchronization
- Security: MFA, sessions, signing keys and recovery
- Audit: administrative events and authorization decisions
- Templates
- Settings

This is a conceptual information architecture, not a finalized UI specification.

## Domain vocabulary

- Principal: human user, group, service identity or federated identity that can receive/exercise access.
- Resource: application, service, API or resource within a hierarchy.
- Action: named capability against a resource.
- Policy: reusable statement describing allowed operations and optional conditions.
- Role: named bundle of policies/permissions assigned to or assumed by a principal under defined rules.
- Grant/attachment: link attaching a role or policy to a principal and optionally a resource scope.
- Permission set: possible higher-level bundle for repeatable access profiles; do not add until its semantics are clear.
- Decision: allow/deny with matched grant, role, policy and safe explanation.
- Template: versioned recipe creating ordinary domain objects, not a runtime policy language.

## Distinctions

1. Authentication answers who the principal is; authorization answers what they may do.
2. OAuth scopes and OIDC claims do not replace resource permissions.
3. A group is a principal for grant assignment; membership supplies its members with effective access.
4. Roles describe reusable capabilities; grants attach them to principals and scopes.
5. Policies describe rules; simple access should not require authoring a policy for every user/service pair.
6. Protocol clients and protected resources are related but not identical. One application may have multiple protocol registrations; a resource may be exposed through multiple hostnames.
7. Caddy reachability does not imply native application-level authorization.

## UX principles

- Start from intent, e.g. give a group read-only access to selected services, not raw policy JSON.
- Show presets first; reveal conditions and protocol-specific settings only when needed.
- Use focused workflows, contextual help and safe defaults.
- Preview created objects and effective access before broad changes.
- Explain inherited and group-derived access and direct exceptions.
- Templates are idempotent and show exactly what they create or modify.
- Progressive disclosure; no giant settings screen.
- Every console action is also available through the versioned API.

## Semantics to decide before implementation

- Whether explicit deny exists in v1.
- How multiple matching allow policies combine.
- Whether conditions are supported in v1 and which trusted context attributes exist.
- Whether role assumption is first-class or roles are only assigned.
- Whether resource inheritance is enabled per grant or resource.
- How emergency/break-glass access works and is audited.

Initial baseline: default deny, deterministic evaluation, no arbitrary policy scripting, explainable decisions.
## Full authorization capability requirement (confirmed 2026-12-03)

The user wants a full-featured authorization model, not RBAC-only. The design must account for:
- RBAC and reusable role/policy assignments.
- Resource- and action-level permissions.
- ABAC and contextual conditions.
- Time-bounded grants.
- MFA/authentication-assurance-aware decisions.
- Explicit deny and deterministic policy combination.
- Role assumption/delegation where justified.
- Resource hierarchy and controlled inheritance.
- Emergency/break-glass access with strong auditing.
- Explainable decisions and simulation.

This is a capability target, not permission to implement an unsafe generic policy scripting engine. Define a constrained, typed policy model with trusted attributes, deterministic evaluation, tests and explainability. The common UX should remain intent-driven and template-based even when the underlying engine is expressive.

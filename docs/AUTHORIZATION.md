# Identity and Authorization Model

## Objective

Support fine-grained access while keeping ordinary administration simple. Administrators should usually work with people, groups, services, roles and grants. Lower-level policy details are progressively disclosed.

## Core entities

- **User:** human identity with immutable subject ID. Username and email are mutable identifiers, not primary keys.
- **Credential / Authenticator:** password verifier, passkey, TOTP authenticator, recovery code or external identity link.
- **Group:** collection of users. Normal way to assign access to multiple people.
- **Service account:** non-human identity for automation, with narrow scopes, expiry/rotation metadata and audit attribution.
- **Client:** OAuth/OIDC registration with client type, redirect URIs, grant types, authentication method, scopes and lifecycle state.
- **Resource:** protected thing, initially a service/application. Stable unique identifiers, e.g. service:media/jellyfin.
- **Action:** operation on a resource, e.g. access, view_status, view_logs, restart, configure.
- **Permission:** capability/action meaningful for a resource or resource type.
- **Role:** reusable set of permissions. Avoid one role per user/resource combination.
- **Grant / Role binding:** associates a user or group with a role over a resource or resource scope.
- **Policy:** runtime rule. Initially mostly generated from role grants and simple constraints; administrators should not need to author a policy for every ordinary grant.
- **Template:** versioned recipe that creates/reuses groups, roles, resources and grants. Not evaluated at runtime.

## Relationships

    User ---- GroupMembership ---- Group
      |                               |
      +----------- Principal ---------+
                       |
                     Grant
                       |
                      Role
                       |
                  Permissions
                       |
                 Resource/Scope
                       |
                Authorization
                       |
                  ALLOW / DENY

Direct user grants are supported for exceptions, but group-derived grants are preferred and direct grants must be visible in effective-access views.

## Resource hierarchy

    service:media
      service:media/jellyfin
      service:media/immich
      service:media/navidrome

    service:infrastructure
      service:infrastructure/portainer
      service:infrastructure/grafana

Parent grants apply to descendants only when inheritance is explicitly enabled. A resource category is organizational metadata unless explicitly used as an authorization scope.

## First-release evaluation semantics

- Default deny.
- Only active users, groups, grants, roles, clients and resources participate.
- Avoid nested groups initially.
- A grant applies only to its declared resource and actions.
- Parent inheritance is opt-in and visible.
- Expired or revoked grants are ignored.
- Disabled users and revoked sessions cannot access protected resources.
- Errors, missing required attributes, ambiguous matches or database failures deny access.
- Do not expose explicit deny rules in the first release. Add them only with a documented precedence model and exhaustive tests.

## Decision explanation

Example allow response:

    {
      "decision": "allow",
      "subject": "user_01J...",
      "resource": "service:media/jellyfin",
      "action": "access",
      "matchedGrant": "grant_01J...",
      "via": {
        "group": "group_media",
        "role": "role_media_viewer"
      },
      "reason": "group grant provides the requested action"
    }

A denial should identify the safe reason, normally no applicable grant. Never expose sensitive policy details to an unauthenticated requester.

## Example setup

Goal: Alice and Bob need media access.

1. Select the Media viewers template.
2. Select or create group Media users.
3. Select the Media category or individual services.
4. Review the proposed role and actions.
5. Apply.
6. Add Alice and Bob to the group.

Adding Charlie later requires only a group membership change.

## Effective permissions

The API must answer:
- What can this user do?
- Why can they do it?
- Which grants and groups provide access?
- What changes if a membership or grant is removed?
- Which actions are unavailable and why?

Build this capability early; it powers the permission simulator and makes access maintainable.

## Decision API

The domain contract is authorize(subject, resource, action, context). Context may eventually include MFA state, session age, source network, device posture, time and resource attributes.

Each context field needs a trusted source and provenance. Do not trust caller-supplied context merely because it is JSON.

## Tokens versus live authorization

OIDC tokens identify the subject and convey approved identity claims/scopes. They should not be the sole source of rapidly changing resource permissions.

Avoid embedding the complete permission graph in tokens. Use short-lived identity tokens, live policy decisions or introspection for sensitive access, and explicit cache TTL/revocation behavior if caching is introduced.

## Later capabilities

ABAC conditions, explicit deny, temporary grants, approvals, nested groups, relationship-based access, device/network/MFA-aware conditions and delegated administration are deferred until concrete use cases exist.
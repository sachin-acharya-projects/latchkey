# Roadmap

Phases are capability gates, not calendar promises. Do not implement advanced features before security and domain semantics are stable.

## Phase 0 — Discovery and architecture
- [x] Product intent and scope.
- [x] Separate required identity pages from optional admin console.
- [x] Initial domain model and Caddy integration target.
- [x] Initial security requirements.
- [ ] Compare protocol libraries and provider foundations.
- [ ] Finalize language, database and dependency decisions.
- [ ] Complete threat model and trust-boundary diagrams.
- [ ] Validate Caddy/caddy-docker-proxy behavior against deployed versions.

Exit: reviewed architecture and agreed protocol/security scope.

## Phase 1 — Runtime foundation
- [ ] Repository layout and build tooling.
- [ ] Config validation and secret handling.
- [ ] PostgreSQL, migrations, health/readiness.
- [ ] Structured logs, request IDs and observability baseline.
- [ ] Modular application wiring.
- [ ] API versioning, OpenAPI and consistent errors.
- [ ] API-only build/deployment profile.
- [ ] Minimal required authentication UI shell.

Exit: reproducible container build and secure startup.

## Phase 2 — Identity and account security
- [ ] User lifecycle and immutable subject IDs.
- [ ] Password credential lifecycle.
- [ ] Login/logout and browser sessions.
- [ ] Session inventory and revocation.
- [ ] TOTP MFA and recovery codes.
- [ ] Account recovery and bootstrap.
- [ ] Security audit events.
- [ ] WebAuthn/passkeys.

Exit: users authenticate securely and manage/revoke sessions.

## Phase 3 — OAuth2/OIDC
- [ ] Client registry and client authentication.
- [ ] Authorization Code + PKCE.
- [ ] Consent and approved scopes.
- [ ] Asymmetric signing and JWKS.
- [ ] Discovery and UserInfo.
- [ ] Refresh lifecycle and revocation.
- [ ] Introspection as required.
- [ ] Logout/end-session.
- [ ] Conformance and compatibility tests.

Exit: a real OIDC relying party works reliably.

## Phase 4 — Groups, roles and resources
- [ ] Groups and memberships.
- [ ] Service accounts.
- [ ] Resource/action registry.
- [ ] Reusable roles and permissions.
- [ ] Scoped grants/bindings.
- [ ] Explicit resource inheritance.
- [ ] Effective permissions query.
- [ ] Admin API for all entities.

Exit: group membership grants access through reusable roles.

## Phase 5 — Authorization
- [ ] Deterministic default-deny evaluator.
- [ ] Decision API and explanations.
- [ ] Permission simulator.
- [ ] Policy-change audit.
- [ ] Escalation and ambiguity tests.
- [ ] Evaluate policy library necessity.

Exit: every decision can be explained and tested.

## Phase 6 — Caddy forward auth
- [ ] Trusted proxy configuration.
- [ ] Host-to-resource mapping.
- [ ] Login redirect and safe return target.
- [ ] Authenticated-but-denied response.
- [ ] Identity header contract and spoofing tests.
- [ ] Fail-closed behavior.
- [ ] Homelab labels/snippet example.

Exit: protect one real service without service-specific auth code.

## Phase 7 — Templates and optional console
- [ ] Template schema, validation and versioning.
- [ ] Preview and idempotent application.
- [ ] Common homelab templates.
- [ ] Optional console build artifact.
- [ ] Guided user/group/grant workflows.
- [ ] Effective access and simulator views.
- [ ] Audit views.
- [ ] Verify API-only image excludes console assets/routes.

Exit: common administration tasks require few steps and no manual policy JSON.

## Phase 8 — Compatibility and operations
- [ ] Portainer OIDC.
- [ ] Jellyfin OIDC plugin.
- [ ] Generic OIDC guide.
- [ ] Machine-to-machine credentials.
- [ ] Backup/restore and key recovery.
- [ ] Upgrade and migration recovery.
- [ ] Resource/performance measurements on home server.

Exit: real services use NetGuard and recovery is demonstrated.

## Later, only when justified

SAML, LDAP/LDAPS, SCIM, ABAC, explicit deny, temporary grants, approvals, nested groups, delegated administration, external identity providers, Tailscale/device/network-aware context.

## Early non-goals

Microservices, multi-region deployment, arbitrary policy scripting, complex enterprise tenancy, full admin dashboard before API contracts stabilize, and Docker socket access.

## Expanded protocol and IAM planning gates

The long-term product target includes broad OAuth/OIDC, SAML, directory, provisioning, network-authentication and legacy federation interoperability. Before implementation, complete docs/PROTOCOL-COVERAGE.md with explicit provider/client/broker/server roles, supported profiles, priorities, security reviews and test evidence.

The management model should be AWS-IAM-inspired: principals, resources, actions, policies, roles, grants/attachments and explainable decisions. Finalize evaluation semantics before coding: explicit deny, condition support, role assumption, resource inheritance and emergency access.


## User-confirmed scope adjustments (2026-12-03)

- Initial audience: personal homelab with owner, friends, family and guests; product should remain reusable by other installers if distributed publicly.
- NetGuard is authoritative for local identities and authorization.
- Phase 1 focuses on the SSO protocols needed by the user's actual self-hosted apps, not every directory/network protocol.
- Phase 2 adds upstream external identity brokering/account linking (Google/GitHub/Microsoft examples) and migration assistance for Authentik/Keycloak.
- Administrator MFA is mandatory; passkeys are first-class; SMTP-backed email delivery/recovery is planned.
- Runtime/API and optional admin console are separate containers.
- PostgreSQL preferred; SQLite supported and auto-selected only when no DB is configured.
- Caddy remains Docker Compose/config managed; NetGuard supplies the integration contract but does not manage Caddy.
- No Authentik/Keycloak migration is needed for the author's initial deployment.
- Phase 1 protocol issuer/consumer direction remains unresolved pending user clarification.


## Additional user-confirmed requirements (2026-12-03)

- Full authorization capability is a product target: RBAC, resource/action permissions, ABAC/context conditions, time-bounded grants, MFA-aware decisions, explicit deny, role assumption/delegation, resource inheritance and break-glass access. Define constrained deterministic semantics and a safe typed policy model before implementation.
- Bitwarden/Vaultwarden is a first-class integration candidate. Its exact integration purpose remains to be clarified; do not assume it is an identity source or credential backend.
- SMTP-backed email delivery and recovery are expected.
- Service discovery through Docker labels is a required direction to investigate, alongside manual API/console registration. Caddy remains Docker Compose/config managed by the user.

## Identity direction resolved (2026-12-03)

- NetGuard is the authoritative source of truth for local identities and authorization.
- Phase 1: NetGuard issues identities and authentication artifacts to applications (OAuth 2.0 Authorization Server, OIDC Provider, SAML IdP where required, Caddy forward-auth). Applications can be existing homelab services or independently developed applications such as Melora.
- Phase 1 does not consume upstream social identities.
- Phase 2: external social sign-in/upstream identity brokering for Google, GitHub, Microsoft and other providers, linked to existing local NetGuard identities. External providers do not become authoritative for local users or permissions.
- Vaultwarden is an ordinary protected SSO integration target where supported, included in compatibility testing. No credential-store coupling is intended.
- The previously documented protocol-direction ambiguity is resolved and superseded.

# Protocol Coverage Matrix

This is the authoritative compatibility register. A protocol name alone is not proof of full support.

Statuses: Target = accepted product goal, not implemented; Research = feasibility/security assessment; Experimental = implemented but not production-supported; Supported = documented profile passes tests; Deferred = postponed; Unsupported = intentionally excluded with rationale.

| Family | Capability | NetGuard role | Initial status | Acceptance evidence |
|---|---|---|---|---|
| OAuth 2.0 | Authorization Code + PKCE | Authorization server | Target | RFC 9700 profile and interoperability |
| OAuth 2.0 | Client Credentials | Authorization server | Target | Service identities, narrow scopes, rotation |
| OAuth 2.0 | Refresh/revocation/introspection | Authorization server | Target | Rotation/reuse and endpoint tests |
| OAuth 2.0 | Device Authorization | Authorization server | Deferred | Constrained-input client tests |
| OAuth 2.0 | Token Exchange | Authorization server | Deferred | Delegation use case and security review |
| OAuth 2.0 | PAR/JAR/JARM | Authorization server | Deferred | Profile and conformance tests |
| OAuth 2.0 | DPoP/mTLS | Authorization/resource server | Deferred | Sender-constrained token tests |
| OAuth 2.0 | CIBA | Authorization server | Deferred | Backchannel authentication tests |
| OIDC | Core/Discovery/JWKS/UserInfo | OP | Target | OIDC conformance and real clients |
| OIDC | RP-initiated logout | OP | Target | Session/client compatibility tests |
| OIDC | Front/back-channel logout | OP/RP | Deferred | Per-client conformance |
| OIDC | Upstream OIDC brokering | RP/broker | Target | Secure account linking and claims mapping |
| SAML 2.0 | SP-initiated SSO | IdP | Target | Signed assertions, metadata and bindings |
| SAML 2.0 | IdP-initiated SSO | IdP | Deferred | Explicit opt-in and risk documentation |
| SAML 2.0 | SAML IdP brokering | SP/broker | Target | Metadata trust and account linking |
| LDAP/LDAPS | Directory service | Directory server | Research | Schema, ACL, TLS and bind tests |
| LDAP/LDAPS | Upstream directory | Directory client | Research | Sync and source-of-truth semantics |
| SCIM 2.0 | Users/groups provisioning | SCIM server | Target | Schema, filtering, pagination and PATCH |
| SCIM 2.0 | Outbound provisioning | SCIM client | Deferred | Mapping and deprovisioning tests |
| RADIUS | Authentication | RADIUS server | Research | EAP profile, secret handling and isolation |
| RADIUS | Upstream proxy | RADIUS proxy | Deferred | Concrete network use case |
| Kerberos | KDC/trust integration | KDC/client | Research | Separate feasibility assessment |
| CAS | SSO | CAS server/client | Deferred | Legacy application demand |
| WS-Federation | Federation | IdP/RP | Deferred | Legacy application demand |
| Caddy | Forward authentication | Proxy adapter | Target | Fail-closed and header-spoofing tests |

## Support gate

A capability becomes Supported only when its exact profile is documented, security-sensitive defaults are reviewed, positive and negative tests exist, interoperability has been tested against a real implementation, limitations are documented, and key/secret lifecycle is defined.

Update this matrix whenever implementation or scope changes.
## Phase 1 and Phase 2 priority

The user has narrowed Phase 1 to the protocols actually needed by self-hosted services. Initial compatibility targets:
- Caddy forward-auth (proxy integration; not itself an identity protocol).
- OIDC for Portainer, Grafana, Gitea and generic OIDC applications.
- Jellyfin's selected SSO integration (verify plugin capabilities and version).
- SAML 2.0 for generic SAML service providers if an immediate target requires it.

LDAP/LDAPS server, SCIM provisioning, RADIUS, Kerberos, CAS and WS-Federation are not Phase 1 requirements absent a concrete consumer. They remain candidates for later phases.

Phase 2: external identity brokering/account linking for providers such as Google, GitHub and Microsoft. The external identity authenticates an existing local NetGuard identity; local NetGuard identity, group membership and authorization remain authoritative.

**Open protocol-role issue:** the user described Phase 1 as "only consumes external identities" while also requiring protocols used by applications to consume SSO from NetGuard. These imply different issuer/consumer roles. Do not mark a direction as decided until clarified.

## Confirmed identity direction and phases (2026-12-03)

### Phase 1: NetGuard is the issuer
- OAuth 2.0 Authorization Server and OIDC Provider (OP), for Portainer, Grafana, Gitea, generic OIDC clients and custom applications such as Melora.
- SAML 2.0 Identity Provider (IdP), where required by target self-hosted applications.
- Caddy forward-auth integration for generic web applications.
- Jellyfin SSO compatibility, based on the actual selected plugin and its supported issuer/proxy flows.
- Vaultwarden compatibility as a protected service/SSO target where its supported configuration allows it.

NetGuard does not consume upstream social identities in Phase 1. Its local user database and authorization model remain authoritative.

### Phase 2: upstream identity brokering
- Google, GitHub, Microsoft and other external OIDC/SAML providers as sign-in methods for existing NetGuard identities.
- Broader federation/provider-consumer roles and additional protocols based on user demand.

LDAP/LDAPS server, SCIM provisioning, RADIUS, Kerberos, CAS and WS-Federation are not Phase 1 requirements absent a concrete consumer. Their future inclusion must be justified by real integration use cases.

The capability matrix must distinguish protocol role (issuer/provider vs client/consumer vs broker), exact profile, implementation status, test evidence and known limitations.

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
# Authentication and Protocol Requirements

## Strategy

Implement established standards and interoperate with ordinary applications. OAuth 2.0 is an authorization framework; OpenID Connect adds standardized identity. Use OIDC when a service needs to authenticate a human and learn their identity.

## Initial OIDC/OAuth scope

Prioritize:
- OpenID Connect Discovery.
- Authorization Code flow.
- PKCE S256 for public clients.
- Appropriate client authentication for confidential clients.
- Asymmetric ID-token signing and JWKS.
- UserInfo.
- Refresh tokens with rotation and reuse detection where supported.
- Token revocation and introspection where required.
- RP-initiated logout.
- Strict redirect URI validation.
- State and nonce validation.
- Consent and approved-scope handling.
- Client Credentials for machine-to-machine access using distinct service identities and narrow scopes.

Do not support Resource Owner Password Credentials or implicit grant for new integrations. Never issue tokens from an unvalidated redirect or accept wildcard redirect URIs.

## Scopes versus permissions

OIDC scopes request identity information or protocol capabilities, such as openid, profile, email and offline_access.

NetGuard resource permissions describe what a subject may do to a protected resource, such as service:jellyfin/access or service:portainer/restart.

Do not conflate OAuth scopes with the resource authorization model. An OIDC client requesting a scope does not automatically receive access to every homelab service.

## Authentication methods

Initial: password authentication using a modern memory-hard password hash, TOTP MFA, recovery codes, browser session management and revocation.

Planned: WebAuthn/passkeys, email verification/recovery adapter and external identity brokering.

Prioritize passkeys before adding many legacy authentication methods. Email delivery must not be mandatory for a self-hosted installation; recovery configuration is explicit.

## Browser sessions

- Secure, HttpOnly, appropriately SameSite cookies.
- TLS outside explicit local development.
- CSRF protection on state-changing browser requests.
- Session rotation after authentication and privilege changes.
- Idle and absolute expiry.
- Session inventory and remote revocation.
- No session IDs in URLs or logs.
- Document logout behavior across NetGuard and relying parties.

The browser session is distinct from OAuth access and refresh tokens.

## Key management

- Asymmetric signing keys with unique key IDs.
- Private keys stored outside source tree and container image.
- JWKS exposes public keys only.
- Retain previous public keys for maximum token lifetime plus clock skew.
- Rotation is transactional and restart-safe.
- Document key backup, recovery and emergency compromise procedures.
- Never silently create a new issuer key on each restart.
- Evaluate RS256 and ES256 against real client compatibility.

## Compatibility matrix

Test real clients/services:
- Portainer OIDC.
- Generic OIDC applications.
- Jellyfin SSO plugin.
- Caddy forward auth.
- CLI/service-account OAuth client.
- Browser SPA using Authorization Code + PKCE.

Each guide records issuer/discovery URL, client type, callback URI, scopes, claim mapping, logout behavior and limitations.

## Conformance

Before release:
- Run OpenID Foundation conformance tests or equivalent maintained suites.
- Test invalid state/nonce, code replay, redirect mismatch, PKCE mismatch, expiry/revocation, key rotation and refresh-token reuse.
- Verify discovery metadata matches implemented endpoints.
- Verify issuer, audience, signature, expiry, nonce and authorized-party handling.
- Test clock skew and concurrent refresh.
- Pin protocol library versions and review security advisories.

## Protocol library decision

ORY Fosite is a candidate, not a complete provider. It implements important OAuth2/OIDC protocol handlers but leaves identity authentication, session management, persistence and provider-specific interactions to the integrating application.

NetGuard owns its user/session/consent model and reuses maintained protocol code for standards-critical mechanics. Do not write token signing, cryptographic primitives or authorization-code validation from scratch.

## Expanded interoperability requirement

NetGuard's long-term goal is broad interoperability across OAuth 2.0, OpenID Connect, SAML 2.0, directory, provisioning, network-authentication and legacy federation protocols. It is not enough to implement only an OIDC issuer and call the product a complete identity provider.

For each protocol, distinguish whether NetGuard acts as:
- Provider / authorization server / identity provider.
- Client / relying party / service provider.
- Upstream identity broker.
- Directory or provisioning server.
- Directory or authentication client.
- Enforcement adapter.

"Every protocol" is an ambitious compatibility goal, not a promise to implement every proprietary, obsolete or unsafe variation. Maintain a protocol matrix with exact supported profiles, versions, flows, bindings, algorithms, limitations, conformance evidence and status. Never claim full support based on a narrow happy-path implementation.

### OAuth 2.0 capabilities to evaluate

- Authorization Code + PKCE.
- Client Credentials for machine-to-machine identities.
- Refresh token rotation, reuse detection and revocation.
- Token introspection and revocation endpoints.
- Device Authorization Grant.
- Token Exchange.
- JWT and SAML bearer assertion grants where required.
- Authorization Server Metadata and resource-server metadata.
- Dynamic Client Registration with explicit controls.
- Pushed Authorization Requests (PAR).
- JWT-Secured Authorization Requests (JAR).
- JWT-Secured Authorization Response Mode (JARM).
- DPoP and mutual-TLS sender-constrained tokens.
- Private Key JWT client authentication.
- Rich Authorization Requests.
- CIBA as a later compatibility target.

Do not implement extensions solely to increase a feature count. Track specification, concrete use case, security review, interoperability and maintenance cost. Implicit and Resource Owner Password Credentials grants must not be enabled for new clients.

### OpenID Connect

Target Core, Discovery, JWKS, UserInfo, standard claims/scopes, logout, session management where supported, pairwise subjects, client authentication methods, claims release and upstream OIDC brokering. Run OIDC conformance and real relying-party tests.

### SAML 2.0

Target NetGuard as IdP and, where feasible, SP/broker. Prioritize SP-initiated SSO, metadata import/export, signed assertions/responses, common HTTP-Redirect and HTTP-POST bindings, certificate rollover, NameID/attribute mapping and logout compatibility. IdP-initiated SSO should be an explicit compatibility option with documented risks.

### Other protocol families

- LDAP/LDAPS: directory service and/or upstream directory connector. LDAP is not Kerberos.
- SCIM 2.0: user/group provisioning API and possibly outbound provisioning.
- RADIUS: authentication server and/or proxy for network equipment, VPN and Wi-Fi.
- Kerberos: separately evaluate KDC and trust integration; this is a substantial subsystem.
- CAS and WS-Federation: legacy compatibility adapters based on actual application demand.
- Caddy forward-auth: reverse-proxy enforcement adapter.

### Security baseline

Follow current OAuth Security Best Current Practice, including RFC 9700: exact redirect URI matching, PKCE, strong state/nonce binding, no open redirects, no implicit/password grants for new clients, refresh-token rotation or sender-constraining, and DPoP/mTLS where justified. Reference: https://www.rfc-editor.org/rfc/rfc9700

### Initial delivery order

1. OIDC Authorization Code + PKCE, discovery, JWKS, UserInfo, refresh/revocation/logout.
2. OAuth Client Credentials and introspection.
3. Caddy forward-auth.
4. Common SAML 2.0 IdP profile.
5. Upstream OIDC/SAML brokering.
6. SCIM 2.0.
7. LDAP/LDAPS and RADIUS based on homelab use cases.
8. Advanced OAuth extensions, Kerberos, CAS and WS-Federation according to the compatibility matrix.

This sequence is a proposed delivery order, not a reduction of the long-term interoperability requirement.
## Phase scope clarified by the user (2026-12-03)

The long-term goal is broad interoperability, but Phase 1 is intentionally narrower: implement only the SSO/authentication protocol profiles required by the user's self-hosted applications. The user's initial integration shortlist is Caddy forward-auth, Portainer OIDC, Jellyfin SSO, Grafana OIDC, Gitea OIDC, generic OIDC and generic SAML applications.

Do not implement LDAP server, RADIUS, Kerberos, SCIM provisioning or legacy federation in Phase 1 without a concrete immediate consumer. Keep the architecture extensible so these can be added later.

Phase 2 includes external identity brokering/account linking (e.g. Google, GitHub and Microsoft) as a complement to the user's separate OAuth/SSO backend. External login must authenticate/verify a local NetGuard identity; NetGuard remains authoritative for local user records, groups and authorization.

### Protocol-role clarification still required

The user described Phase 1 as NetGuard "only consumes external identities", but also said Phase 1 should implement protocols that self-hosted applications use to take in SSO. These are not the same role:
- If NetGuard is an identity provider for applications, it **issues** assertions/tokens and applications consume them (e.g. OIDC provider, SAML IdP).
- If NetGuard consumes an external identity provider, NetGuard acts as an OIDC relying party or SAML service provider/broker.

Do not resolve this contradiction by assumption. Confirm whether the Phase 1 intent is (a) NetGuard issues identities to applications, (b) NetGuard consumes upstream identities, or (c) both. Phase 2 external social/provider brokering is separately stated as a later capability.

The initial service compatibility shortlist is: Caddy forward-auth, Portainer OIDC, Jellyfin SSO plugin, Grafana OIDC, Gitea OIDC, generic OIDC clients and generic SAML service providers. Verify the actual supported protocols and plugin versions before committing to a release profile.

## Identity direction — resolved by user (2026-12-03)

NetGuard owns local identities and is the authoritative source of truth. **Phase 1 NetGuard issues identities and authentication artifacts to relying applications.** Applications inside and outside the homelab can integrate NetGuard as their authentication provider; an independently developed application such as Melora should be able to use standard NetGuard endpoints without bespoke coupling.

Phase 1 protocol roles therefore include:
- OAuth 2.0 Authorization Server / OpenID Connect Provider (OIDC OP) for applications consuming NetGuard SSO.
- SAML 2.0 Identity Provider (SAML IdP) where required by target applications.
- Caddy forward-auth as a proxy authentication integration for generic web applications (not itself an identity protocol).
- Any additional issuer-side protocol only where an actual Phase 1 self-hosted application requires it.

NetGuard also has its own local login experience for administrators and users. Social sign-in through Google/GitHub/Microsoft is a future convenience for authenticating an existing local NetGuard identity; it is not the authority for local users or permissions.

**Phase 2** adds upstream identity brokering/account linking and broader provider/consumer interoperability. An external identity must map to an existing or explicitly linked NetGuard identity; local groups and authorization remain authoritative.

The earlier question about whether Phase 1 consumes upstream identities is resolved: it does not. The previous statement that Phase 1 was "only consuming external identities" was a misunderstanding by the user and is superseded by this decision.

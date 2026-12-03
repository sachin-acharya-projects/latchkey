# Service Integration

## Philosophy

NetGuard is the central identity and authorization authority. Support multiple enforcement patterns:
1. Native OIDC when a service supports it.
2. Forward authentication at Caddy for browser applications without native SSO.
3. OAuth2 access tokens and introspection for APIs.
4. Dedicated adapters only when a service needs special behavior.

Caddy is an integration point, not a required part of NetGuard.

## Caddy forward-auth contract

Proposed endpoint: GET /api/v1/integrations/forward-auth

It receives original request context from Caddy: host, method, URI, client address from a trusted proxy chain, relevant TLS/proxy metadata, and the browser session cookie. Exact headers and trust rules must be documented before implementation.

### Response semantics

- 2xx: authenticated and authorized; Caddy continues to the upstream.
- 302: unauthenticated browser request; redirect to NetGuard login with a safe validated return target.
- 403: authenticated but not authorized.
- 401: missing/invalid non-browser credentials where redirect is inappropriate.
- 5xx: internal error; protected request must not reach the upstream.

Never turn an internal error into an allow.

### Trusted identity headers

On success NetGuard may return a minimal configured set such as Remote-User, Remote-Email and Remote-Name. Remote-Groups is optional and only included deliberately.

Caddy copies only explicitly configured response headers. The upstream must not be directly reachable from an untrusted network if it relies on these headers.

Client-supplied identity headers are untrusted. Configure proxy behavior to remove/overwrite spoofable identity headers and verify the exact behavior of the deployed Caddy version and upstream application. Identity headers are not a substitute for service-native authorization.

Do not send the full policy graph or sensitive user attributes in headers.

## Caddy integration target shape

    (netguard-auth) {
        forward_auth netguard:8080 {
            uri /api/v1/integrations/forward-auth
            copy_headers Remote-User Remote-Email Remote-Name
        }
    }

A protected service can import the shared snippet:

    labels:
      caddy: jellyfin.example.test
      caddy.reverse_proxy: "{{upstreams 8096}}"
      caddy.import: netguard-auth

Validate exact label/snippet syntax against the deployed caddy-docker-proxy version before publishing a production recipe.

The NetGuard endpoint must be reachable only on the trusted internal proxy network, not exposed as an unprotected public service.

## Authorization mapping

Forward auth is a coarse request gate. Initially each protected hostname maps explicitly to a NetGuard resource and requires action access.

Example: jellyfin.example.test maps to service:media/jellyfin.

Do not infer authorization from arbitrary Host headers, suffix matches or user-controlled input. Path-specific rules are later work and require careful canonicalization.

## OIDC integration

For each client provide issuer/discovery URL, client ID, secret (if confidential), authentication method, exact redirect URI, scopes, claim mapping, logout URL and group/role claim behavior if supported.

Never reveal a client secret again after creation. Support rotation/replacement.

## API integration

Services may use JWT verification through discovery/JWKS, introspection for opaque tokens, narrowly scoped client-credentials tokens, or the live authorization decision API.

A valid token is not proof of permission to perform every action. Resource servers enforce the scopes/permissions relevant to their operations.

## Future adapters

LDAP/LDAPS, SAML 2.0, SCIM, Tailscale context, Docker discovery and service-specific adapters are possible later. Do not build an adapter without a concrete integration need.
## Confirmed initial integration direction (2026-12-03)

### Caddy
- Caddy remains independently managed by the user's Docker Compose and caddy-docker-proxy configuration.
- NetGuard does not manage or rewrite Caddy configuration in the initial scope.
- Plan for an opt-in Docker-label discovery/registration mechanism so services can declare a NetGuard resource identity and relevant integration metadata. Manual resource registration through API or admin console remains supported.
- Discovery must be explicit and safe: labels should not silently grant access, create wildcard permissions or expose a service. Define ownership, reconciliation, deletion and conflict behavior before implementing the watcher.
- Preserve reproducibility: Caddy labels/config remain the source of truth for proxy routing; NetGuard stores identity and authorization configuration. Do not couple NetGuard's runtime to Docker socket access by default. Evaluate a narrowly scoped read-only Docker API/socket proxy or an external discovery agent if label discovery is implemented.

### Initial compatibility targets
- Caddy forward-auth for generic web services.
- Portainer OIDC.
- Jellyfin SSO integration (verify exact plugin and supported flow).
- Grafana OIDC.
- Gitea OIDC.
- Generic OIDC relying parties and generic SAML service providers, as required by actual deployments.

Verify service/plugin versions and supported protocol profiles before marking each integration supported.

### Future integrations
- External identity brokering/account linking for Google, GitHub, Microsoft and other OIDC/SAML providers is Phase 2.
- Authentik and Keycloak migration tooling is Phase 2; not needed for the author's initial migration.
- LDAP/LDAPS, SCIM, RADIUS, Kerberos and legacy federation remain later capabilities unless an immediate consumer requires them.

### Bitwarden / Vaultwarden
The user wants first-class consideration for the existing Bitwarden/Vaultwarden service. The exact integration role is not yet defined. Do not assume Vaultwarden is an identity provider, credential store backend, passkey provider or secrets manager for NetGuard without clarification. Record the intended use case before designing a protocol or integration.

## Identity direction and service integrations — confirmed (2026-12-03)

NetGuard is the authoritative local identity provider. In Phase 1 it issues SSO identities/tokens/assertions to applications. It must provide standard endpoints and protocols so custom applications (including the user's Melora project) can integrate NetGuard as an authentication provider without bespoke NetGuard-specific coupling.

Initial compatibility targets:
- Caddy forward-auth for generic web applications.
- Portainer OIDC.
- Grafana OIDC.
- Gitea OIDC.
- Jellyfin SSO integration (verify the selected plugin's exact protocol and issuer requirements).
- Vaultwarden SSO where supported by the selected Vaultwarden/Bitwarden deployment and licensing/configuration.
- Generic OIDC clients and SAML service providers.
- A documented custom-application integration path using standard OIDC/OAuth endpoints, discovery metadata, JWKS and documented claims/scopes.

Vaultwarden is a protected application integration, not a credential backend or identity authority for NetGuard. No special coupling of NetGuard's credential storage to Vaultwarden is intended. Include it in compatibility tests, but do not invent unsupported SSO capabilities; verify actual product/plugin support before promising it.

External social sign-in and upstream identity brokering (Google/GitHub/Microsoft) are Phase 2 and authenticate/link an existing local NetGuard identity. NetGuard remains authoritative for local users, groups and authorization.

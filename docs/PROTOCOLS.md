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
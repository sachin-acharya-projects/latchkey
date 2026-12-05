# OIDC / OAuth2
Built on `zitadel/oidc/v3/pkg/op` with our `Storage` implementation, which delegates to `core`, `authz` and `crypto`.

## Endpoints (issuer `https://auth.<domain>`, one issuer per realm)
`/.well-known/openid-configuration`, `/oauth2/authorize`, `/oauth2/token`, `/oauth2/userinfo`, `/oauth2/introspect`, `/oauth2/revoke`, `/oauth2/end_session`, `/oauth2/device_authorization`, `/oauth2/par`, `/oauth2/jwks`.

> **Difference from Authentik:** there is a single issuer instead of one per application, which makes app configuration simpler. Per-app discovery aliases at `/app/<slug>/.well-known/openid-configuration` are provided for apps that need a per-app issuer path, and all of them point to the same keys.

## Supported features
| Feature | Phase |
|---|---|
| Authorization code with PKCE (S256 is required for public clients) | P1 |
| Refresh tokens with rotation and reuse detection (revoke the whole family on reuse) | P1 |
| Client credentials (service accounts) | P1 |
| RP-initiated logout, back-channel logout | P1 |
| Introspection, revocation | P1 |
| Device authorization grant (TVs, CLI) | P2 |
| PAR, DPoP | P6 |
| Token Exchange RFC 8693 (assume role, delegation) | P4 |
| RAR (`authorization_details`) | P6 |
| Dynamic client registration (admin-token-gated) | P6 |

## Tokens
- **Access token:** a JWT (default) or an opaque token, chosen per App. TTL is 10 minutes. `aud` is the client id plus any resource indicators.
- **ID token:** TTL 10 minutes. The signing alg defaults to **ES256**, with **RS256** available per App for legacy apps.
- **Refresh token:** opaque. 30-day absolute TTL and 7-day idle TTL. Stored as a hash.
- **Keyring:** one key is active and one is "next", published in JWKS ahead of use. Keys rotate every 30 days (configurable). A retired key stays in JWKS until the maximum token TTL has passed.

## Claims
| Scope | Claims |
|---|---|
| `openid` | `sub` (public or pairwise per app), `auth_time`, `acr`, `amr`, `sid` |
| `profile` | `preferred_username` (**per-app**), `name`, `given_name`, `family_name`, `picture`, `locale` |
| `email` | `email` (per-app), `email_verified` |
| `groups` | Values from App Role mappings (for example `["admins"]`), **not** raw Latchkey groups unless the App opts in |
| `roles` | App role slugs |
| custom | Per-App claim mappings from user attributes or templates |

**Authorization:** the authorize endpoint and every refresh call `Decide(<app>:access)`. A denial returns `access_denied` to the RP, with a friendly page if the user is interactive.

## Blueprint-provided app settings
Each OIDC blueprint shows the exact values to paste into the app: issuer or discovery URL, client id and secret (secret shown once), redirect URI, scopes, and the username claim.

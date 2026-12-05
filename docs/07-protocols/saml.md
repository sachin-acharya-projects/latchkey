# SAML 2.0 IdP
Built on `crewjam/saml` (IdP side).

## Endpoints (per App)
- `/saml/<app>/metadata`: IdP metadata (signing cert, SSO URLs)
- `/saml/<app>/sso`: HTTP-Redirect and HTTP-POST bindings
- `/saml/<app>/slo`: single logout (best effort)
- `/saml/<app>/init`: IdP-initiated sign-in from the user's app launcher

## Config
- Import the SP metadata by URL or XML, or enter the entity ID and ACS URLs by hand.
- NameID format: `persistent` (pairwise stable id; the default), `emailAddress` (per-app email) or `unspecified` (per-app username).
- Responses and assertions are signed (RSA-SHA256). Encryption is optional when the SP provides a certificate.
- Attribute statements come from the App's attribute map: username, email, name, and groups or roles from the App Role mappings.
- Signed AuthnRequests are validated when the SP metadata has a certificate. An unsigned request is accepted only if the App allows it.

## Security
- Strict ACS URL allow-list, InResponseTo tracking, a 5-minute assertion validity window with 60 s clock skew, and replay cache.
- XML signature validation relies on the library. CI runs a regression test suite for signature-wrapping attacks.

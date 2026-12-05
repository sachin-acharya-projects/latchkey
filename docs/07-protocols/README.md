# 07: Protocols
All protocols are **thin adapters**. They parse and validate the wire format, call `core` for identity and the session, call `authz.Decide`, and render the response. None of them contains authorization logic.

| Doc | Phase |
|---|---|
| [forward-auth](forward-auth.md) | P1 |
| [oidc](oidc.md) | P1 |
| [ldap](ldap.md) | P3 |
| [scim](scim.md) | P4 |
| [saml](saml.md) | P5 |

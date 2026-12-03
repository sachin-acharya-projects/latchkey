# Security Requirements and Threat Model

This is an initial baseline, not a completed threat model or security audit. NetGuard is security-critical: compromise may expose every service protected by it.

## Assets

Passwords and password verifiers; passkey/MFA material; sessions, authorization codes and tokens; OAuth client secrets and service credentials; signing keys; identity/group data; grants and policies; audit history; bootstrap credentials; administrative API access.

## Threat scenarios

Consider unauthenticated internet/tailnet users, low-privilege users escalating privileges, compromised downstream services, malicious OAuth clients, compromised containers/hosts, stolen sessions/refresh tokens, compromised administrators, and proxy/header/redirect abuse.

## Mandatory properties

### Authentication
- Modern password hashing (Argon2id preferred) with reviewed parameters.
- Rate limits for login, recovery, MFA, token and sensitive admin operations.
- Generic responses where account enumeration is possible.
- Account disablement and global session/token revocation.
- Stronger authentication for sensitive admin actions where configured.

### OAuth/OIDC
- Strict redirect URI matching.
- Authorization Code + PKCE.
- State and nonce validation.
- Short-lived, single-use authorization codes.
- Correct issuer, audience, signature, expiry and authorized-party validation.
- Refresh-token rotation/reuse detection where supported.
- Revocation and key-rotation overlap.
- No implicit or password grant for new clients.
- Secure client-secret generation, storage, display and rotation.

### Browser and proxy
- Secure HttpOnly cookies and CSRF protection.
- Validate post-login return targets to prevent open redirects.
- Trust forwarded headers only from configured proxy networks.
- Never trust client-supplied identity headers.
- Do not expose forward-auth as an untrusted bypass.
- Fail closed on policy or dependency errors.

### Authorization
- Default deny.
- Enforce server-side on every protected operation.
- Distinguish authentication from authorization.
- Check permissions on every administrative API endpoint.
- Revoke access promptly after disablement, membership removal or grant revocation.
- Explain decisions without leaking sensitive policy data.

### Storage and cryptography
- Never log passwords, secrets, raw tokens, recovery codes or private keys.
- Encrypt recoverable secrets at rest with authenticated encryption and separately protected keys.
- Store only verifiers/hashes for credentials that need not be recovered.
- Use reviewed cryptographic libraries and algorithms.
- Protect database and signing-key backups.
- Least privilege for database roles and filesystem permissions.

## Audit

Record successful/failed authentication, MFA/passkey changes, session creation/revocation, user/group/membership changes, client/secret changes, role/grant/policy changes, relevant authorization decisions, API credential lifecycle and key lifecycle.

Include timestamp, actor/subject, action, target, outcome, request/correlation ID and safe explanation metadata. Never include raw credentials or tokens.

Audit records should resist silent modification/deletion by ordinary administrators. Retention/export must be documented.

## Bootstrap and recovery

First-run setup is explicit and one-time. Generate a high-entropy bootstrap secret or require controlled interactive setup. No default credentials. Expire bootstrap access after setup. Document recovery without routine database editing; audit emergency recovery.

## Operational security

- Run non-root where possible.
- Read-only filesystem where practical; drop unnecessary Linux capabilities.
- Do not mount Docker socket into NetGuard.
- Expose only required ports; separate database from public ingress.
- Pin images/dependencies; publish SBOMs and vulnerability scans.
- Health/readiness endpoints must not leak secrets.
- Provide secure backup/restore for database and signing keys.
- Document upgrades and migration recovery.

## Testing and release gate

Test authorization semantics, privilege escalation, login/MFA/session/token lifecycle, spoofed headers, open redirects, CSRF, replay, refresh-token reuse, key rotation and fail-open behavior. Run dependency/container scanning and protocol conformance.

Do not call NetGuard production-ready until threat model review, conformance tests, negative security tests, key recovery/rotation verification, fail-closed tests, hardened deployment defaults, and demonstrated upgrade/restore procedures are complete.
## Additional confirmed security requirements (2026-12-03)

- Administrator accounts must require MFA.
- Passkeys/WebAuthn are first-class and should be a preferred authentication method.
- TOTP and recovery codes are also in the accepted authentication baseline.
- SMTP will be configured for email delivery and account-recovery workflows.
- External Google/GitHub/Microsoft authentication is a Phase 2 capability and must authenticate/link an existing authoritative local NetGuard identity; it must not silently replace local identity or authorization ownership.
- Docker-label service discovery must never imply authorization. A discovered service is only a resource candidate; access remains default-deny until an explicit grant/policy is configured.
- A configured PostgreSQL backend being unavailable must fail closed. Do not silently switch to SQLite, which could create an empty or divergent identity store.

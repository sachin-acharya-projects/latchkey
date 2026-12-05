# 06: Authentication

## Login pipeline (fixed state machine; see ADR-0014)
```
start ─► IDENTIFY ─► AUTHENTICATE ─► MFA? ─► ENROLL? ─► CONSENT? ─► DONE
            │            │ passkey (usernameless via discoverable creds: skips IDENTIFY)
            │            │ password
            │            │ magic link (only when SMTP configured)
            │            │ upstream IdP (P6 federation)
            └─ unknown user → same UX as wrong password (no enumeration)
```
- The state lives in a short-lived, encrypted, signed `lk_flow` cookie that is bound to the browser, plus a DB row for auditing.
- **MFA is required when** the user setting requires it, a policy step-up obligation asks for it (`auth.mfa`, `auth.acr`), or a realm guardrail requires it (for example, for admins).
- **Enrollment is forced when** a requirement exists but the user lacks the factor (for example, the "admins need passkey" rule). There is a grace period setting.
- **Consent** is shown only for apps with `consent: explicit` or for third-party clients. It is remembered per (user, client, scopes).

## Factors
| Factor | Details |
|---|---|
| Password | argon2id (m=64 MiB, t=3, p=1, tunable). Minimum length 10 and maximum 256. Checked against a top-100k breached-password list bundled offline. Optional HIBP k-anonymity lookup (off by default for privacy). Policy follows NIST 800-63B: no forced composition and no periodic rotation. |
| Passkey / WebAuthn | Discoverable credentials. Several per user, each with a label. Attestation is `none`. User verification is `preferred` (`required` for gold). |
| TOTP | RFC 6238, SHA1, 6 digits, 30 s, ±1 step window, replay protection (the last used step is stored). |
| Recovery codes | 10 single-use codes, stored hashed, generated when MFA is enrolled, and can be regenerated. |
| App passwords | Per-app secrets for LDAP or legacy clients that can't do MFA. Scoped to one App, revocable, and shown with their last-used time. |
| Magic link | Requires SMTP. A single-use link valid for 10 minutes, bound to the browser that started the flow. |

## Authentication levels (acr)
- `bronze`: password only
- `silver`: password plus TOTP, or a magic link plus TOTP
- `gold`: a passkey with user verification, or a hardware key

`amr` values: `pwd`, `otp`, `hwk`, `swk`, `user`, `mfa`.

## Sessions
- `lk_session` cookie: the domain is the parent domain (so it covers forward-auth on subdomains), with `Secure`, `HttpOnly` and `SameSite=Lax`. The value is a 256-bit random token, and the DB stores only its hash.
- **Lifetimes** are configured per realm and can be **overridden per App**:
  - Absolute lifetime: 7 days.
  - Idle timeout: 24 hours.
  - "Remember me" extends both to 30 days.
- **Per-app session policy:** `max_session_age` and `reauth_after`. They are enforced at decision time through the `auth.age` condition, which triggers step-up instead of a full logout.
- **Session rotation** happens on login and on privilege change (step-up).
- **Revocation:** a user can sign out a single session or every session. Admins can revoke any session. Revocation sends OIDC back-channel logout to apps that support it.
- **Concurrent session limit:** optional, set per realm or per group.
- **Device list:** user agent, IP, zone, last seen time and approximate location (if GeoIP is enabled; off by default).

## Account recovery (before SMTP exists)
- **Admin-issued recovery links:** an admin creates a one-time link (valid 24 hours) and shares it out of band. The link allows a new password or passkey, and **MFA must be re-enrolled if the admin chooses**.
- **Recovery codes** let users recover MFA without admin help.
- **`latch admin reset <user>`** is a break-glass CLI command for server operators. It prints a one-time link.
- Once SMTP is configured: self-service "forgot password" with an email link, rate-limited, and always answering "if the account exists, we sent…".

## Email transport (later)
- The `mail` interface has implementations for SMTP (STARTTLS/TLS, works with self-hosted servers or Gmail app passwords), `log` (development), and `none`.
- Templates (invite, recovery, new-device alert, rename notification) are embedded and can be overridden by the user.
- The outbox delivers email, so it is retried and audited.

## Lockout and throttling
- Throttled per account: 5 failures trigger an exponential delay of 1 s, 2 s, 4 s and so on, capped at 15 minutes. Correct attempts are never fully blocked; a CAPTCHA-free design is used.
- Throttled per IP: a token bucket.
- Throttled per IP and username pair: a separate counter, which stops an attacker from locking out a victim from another IP.
- LDAP binds share these counters.

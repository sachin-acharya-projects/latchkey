# 11: Security

## Threat model (STRIDE summary)
| Asset / boundary | Threat | Controls |
|---|---|---|
| Login | Credential stuffing, brute force | argon2id, throttles per account, per IP and per (IP, user), breached-password list, passkeys |
| Session cookie | Theft, fixation | HttpOnly, Secure, SameSite=Lax, rotation on login and step-up, hashed at rest, idle and absolute TTL, device list with revoke |
| Forward-auth headers | Spoofing `Remote-User` by talking to the upstream directly | Caddy strips incoming `Remote-*` headers. Docs require upstream services to be reachable only through Caddy (Docker network). `X-Forwarded-*` is trusted only from trusted proxy CIDRs. |
| Open redirect | `rd`/`redirect_uri` abuse | `rd` must match a registered App host. OIDC uses exact redirect URI matching, with no wildcards in v1. |
| OIDC | Code interception, token replay, mix-up | PKCE required, `iss` in responses, single-use codes (60 s), refresh rotation with reuse detection, DPoP later |
| SAML | Signature wrapping, replay | Library validation, strict ACS, InResponseTo checks, replay cache, regression tests |
| LDAP | Enumeration, cleartext passwords, cross-app leakage | TLS required, uniform errors and timing, per-app view isolation, app passwords |
| Per-app usernames | Account takeover by rename | See 05: skeleton uniqueness, reservations, tombstones, step-up and cooldown |
| Admin API | Privilege escalation | Every call goes through `Decide`, permission boundaries, guardrails (for example "owner role requires passkey"), audit |
| Secrets at rest | DB dump leak | AEAD encryption of client secrets, SCIM tokens and private keys. Hashes for tokens, codes and passwords. |
| Audit log | Tampering | Hash chain, export to Loki, checkpoint hashes in the logs |
| Supply chain | Malicious dependency | Pinned modules, `govulncheck`, SBOM (syft), signed images (cosign), reproducible builds |
| Templates (blueprints, identity) | Template injection | Sandboxed `text/template` with a function allow-list and no I/O. Output is validated. |
| CEL expressions | Resource exhaustion | Cost limits and timeouts at compile and evaluation time |

## Cryptography
- **Master key:** 32 random bytes read from `LATCH_MASTER_KEY_FILE` (Docker secret). It derives sub-keys with HKDF: `secrets-enc`, `cookie-enc`, `flow-enc`, `pairwise-salt`.
- **Secrets at rest:** XChaCha20-Poly1305 or AES-256-GCM with a key id prefix, which allows rotating the master key (`latch keys rotate-master` re-encrypts everything).
- **Token signing:** ES256 by default, with RS256 (2048-bit or larger) per App. The keyring rotates automatically every 30 days, with the next key published 7 days ahead.
- **SAML signing:** a self-signed cert (RSA 3072) per realm, rotated manually with an overlap period, because SPs often pin certificates.
- **Pairwise subject:** `base32(HMAC-SHA256(pairwise-salt, app_id || user_id))[:26]`.
- **Randomness:** `crypto/rand` only. Tokens are 256-bit with base64url prefixes such as `lks_`, `lkk_` and `lkr_`, so secret scanners can detect leaks.

## Audit log
- Every security-relevant action is logged: logins (success and failure), factor changes, renames, grant and policy changes, token issuance (sampled), LDAP binds, admin actions, key rotations and impersonation.
- Hash chain: `hash = SHA256(prev_hash || canonical_json(event))`. `latch audit verify` checks the chain.
- Retention is configurable (365 days by default). Events are also emitted as structured logs, so they can be shipped to Loki.

## Security events and alerts
Triggers: brute-force threshold, login from a new device, login from a new zone or country (if GeoIP is enabled), refresh token reuse, failed rename collisions, guardrail denials and break-glass use. Each produces a `security.alert` event (webhook, email once SMTP is available, and a dashboard badge).

## Hardening defaults
- Container: distroless, non-root UID, read-only root filesystem, no shell, `cap_drop: ALL`.
- HTTP headers: strict CSP (nonce-based, which is possible with static Svelte), HSTS (handled by Caddy), `X-Frame-Options: DENY` and `frame-ancestors 'none'`, `Referrer-Policy: same-origin` on the login pages (not `no-referrer`: with it, Chrome sends `Origin: null` on our own form posts and the CSRF check rejects them; found by the browser test).
- CSRF: double-submit tokens on all cookie-authenticated mutating requests.
- Break-glass: a sealed local `owner` account that can be used only from the CLI or a LAN zone, protected by a passkey. Using it triggers alerts.

## Security process
- `gosec`, `govulncheck`, `staticcheck` and dependency review run in CI.
- Fuzz tests on parsers: LDAP filters, SAML requests, policy documents and templates.
- A security checklist for every protocol phase before release.

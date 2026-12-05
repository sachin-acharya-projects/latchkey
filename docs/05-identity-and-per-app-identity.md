# 05: Identity and per-app identity

## Global identity
- `username`: unique per realm by skeleton. Allowed characters: PRECIS `UsernameCaseMapped` plus `.`, `-` and `_`. 3–64 characters.
- `email`: optional until SMTP exists. It is unique when set.
- `id`: UUIDv7. **The only stable key.** It never changes and is never reused.

## Per-app identity (AppIdentity)
Each App has an **identity template** that defines what the app sees:
```yaml
identity:
  username: "{{ user.username }}"            # default
  email:    "{{ user.email }}"
  display_name: "{{ user.display_name }}"
  attributes:
    uidNumber: "{{ 10000 + user.seq }}"     # e.g. LDAP POSIX apps
```
Template functions: `lower`, `upper`, `slug`, `email_local`, `first`, `last`, `default`, `truncate`. Templates are rendered with Go `text/template` in a sandbox (no I/O), and the result is validated against the username rules.

**Resolution order:** an `app_identities` override row first (source `user` or `admin`), otherwise the rendered template (source `derived`). Derived values are **materialized** on first use and whenever the template changes, so their uniqueness is reserved.

**Where each protocol uses it:**

| Protocol | Per-app username | Stable ID |
|---|---|---|
| forward-auth | `Remote-User` | `Remote-User-Id` (pairwise id) |
| OIDC | `preferred_username`, `nickname` | `sub` (public or pairwise per app) |
| LDAP | `uid`, `cn`, the DN | `entryUUID` |
| SAML | NameID (`unspecified`/`emailAddress` formats) | NameID `persistent` or the `uid` attribute |
| SCIM | `userName` | `externalId` |

## Anti-hijack rules
**Threat:** Alice renames her Jellyfin identity to `bob`, or to a look-alike such as `bоb` or `B0b`. In an app that keys accounts by username (Jellyfin over LDAP, apps using forward-auth headers), she would then log in as Bob's account.

**Controls:**
1. **Normalized uniqueness per App.**
   - `skeleton(s) = UTS39_skeleton(casefold(NFKC(s)))`
   - Unique index on `(app_id, username_skeleton)`.
   - Mixed-script names are rejected unless they come from a single allowed script.
2. **Global namespace reservation.** A per-app username may equal **only your own** global username. It may not match (by skeleton) another user's global username in the realm, nor any reserved name (`admin`, `root`, `administrator`, `system`, `support`, `postmaster`, `abuse`, `noreply`, `null`, `guest`, plus a configurable list).
3. **Tombstones.** When a per-app username is released by rename, user deletion or app deletion, a reservation row is created as `(app, skeleton, held_for_user_id, expires_at=now+90d)`. While it lasts, only the previous holder may reclaim it, and an admin can release it early with an audit entry. Global usernames get tombstones too.
4. **Usernames are output-only.** Users log in to Latchkey with their global identifier. The per-app name is used as an input only for LDAP binds, and those resolve within that App's index.
5. **Risk by account key.** Each App declares `account_key`:
   - `stable_id` (the app links by `sub` or `entryUUID`): renames are low risk. Self-rename is allowed after a fresh login (`auth.age` of 15 minutes or less).
   - `username` or `email`: renames are risky. Self-rename needs **step-up re-authentication**, a **cooldown** (1 rename per 30 days by default), an **admin notification**, and an optional `allow_self_rename: approval` setting that queues an AccessRequest-style approval.
6. **Atomicity.** Renames happen in a single transaction: insert the new identity row (uniqueness checked), insert the tombstone for the old name, write the audit event, then write the outbox event (SCIM rename, webhooks).
7. **Rate limiting and audit.** Rename attempts are rate-limited for each user. Failed collision attempts are logged as security events, because repeated attempts against a victim's name are a signal.

## Self-service
The **Account → My apps** page lists each granted App with the username shown there.
- **Edit** is available when the App's `allow_self_rename` is not `off`.
- A live check reports "available", "taken" or "reserved". It never says *who* holds the name.
- Admins can edit any user's identity from the user page. Admin renames skip the cooldown but are still audited and tombstoned.

## Email per app
The same rules apply. An app email that differs from the global email requires verification once SMTP exists. Until then, only admins can set it.

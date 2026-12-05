# LDAP (read-only, per-app virtual directories)

## Why per-app views
A normal LDAP server exposes one directory, so every app sees the same `uid`. Latchkey instead gives each App its own **virtual subtree**. The connection is identified by its service bind, and the server renders entries from that App's AppIdentity. Jellyfin sees `uid=sachin-acharya` while Gitea's view shows `uid=sachin`. Both resolve to the same person.

## DIT (Directory Information Tree)
```
dc=latchkey                                  (base configurable, e.g. dc=home,dc=example)
└── ou=<app-slug>
    ├── cn=svc                               service bind account for that app
    ├── ou=users
    │   └── uid=<per-app username>           objectClass: inetOrgPerson, posixAccount (opt), latchkeyUser
    └── ou=groups
        └── cn=<app-role mapping value>      objectClass: groupOfNames / posixGroup (opt)
```

## Connection lifecycle
1. **Service bind:** `cn=svc,ou=jellyfin,dc=latchkey` plus the App's bind secret (stored as an argon2 hash). The connection context becomes `app=jellyfin`.
2. **Search:**
   - Only the App's subtree is visible. Searches outside it return `noSuchObject`.
   - Entries are users with `Decide(jellyfin:access, ctx{protocol: ldap})`. Conditions that need interactive context (MFA, step-up) count as satisfied for **listing** but are enforced at **user bind**.
   - Filters are evaluated in memory against rendered entries, with paging (RFC 2696) and a size limit.
3. **User bind:** `uid=sachin-acharya,ou=users,ou=jellyfin,dc=latchkey`.
   - Resolve through `(app, skeleton)`.
   - Verify the **password or an app password** scoped to this App.
   - Run `Decide`.
   - Apply the App's `mfa_policy`:
     - `app_password_only`: the global password is rejected when the user has MFA.
     - `allow_password`
     - `deny`
   - Every failure is reported as `invalidCredentials`, with the same timing.
4. **Anonymous bind** is rejected. **StartTLS or LDAPS** is required, except from the loopback or Docker network if `ldap.allow_plain_internal` is set.

## Attribute mapping (defaults; can be overridden per App)
| LDAP attr | Source |
|---|---|
| `uid`, `cn` | AppIdentity.username |
| `mail` | AppIdentity.email |
| `displayName`, `givenName`, `sn` | profile |
| `entryUUID` | pairwise stable id |
| `memberOf` | DNs of the App Role mapping groups |
| `uidNumber`, `gidNumber`, `homeDirectory`, `loginShell` | Only when the App enables POSIX; numbers come from a per-realm allocator |

## Limits
Read-only: Modify, Add, Delete and password-modify ExOp return `unwillingToPerform`. No referrals. No schema browsing beyond the root DSE plus a minimal subschema.

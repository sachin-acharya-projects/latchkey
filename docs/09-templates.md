# 09: Templates
There are three kinds of templates, all stored as versioned YAML and editable in the UI or in git.

## 1. App blueprints
Built-in blueprints are shipped in `blueprints/` and embedded in the binary. Users can define custom ones per realm.

### Schema
```yaml
apiVersion: latchkey/v1
kind: Blueprint
metadata:
  slug: jellyfin
  name: Jellyfin
  icon: film
  category: Media
  version: 1
inputs:                          # asked in wizard step 2
  - { key: host, label: "Domain", default: "jellyfin.${domain}" }
  - { key: protocol, label: "Login method", enum: [ldap, oidc, fwdauth], default: ldap }
app:
  hosts: ["{{ .host }}"]
  launch_url: "https://{{ .host }}"
  account_key: username          # see 05: drives rename risk rules
  identity:
    username: "{{ user.username }}"
  roles:
    - { slug: viewer, name: Viewer, actions: [jellyfin:access, jellyfin:stream], default: true,
        mappings: { ldap: { memberOf: users }, oidc: { groups: users } } }
    - { slug: admin, name: Administrator, actions: ["jellyfin:*"],
        mappings: { ldap: { memberOf: admins }, oidc: { groups: admins } } }
  protocols:
    ldap:   { when: "{{ eq .protocol \"ldap\" }}", mfa_policy: app_password_only }
    oidc:   { when: "{{ eq .protocol \"oidc\" }}", redirect_uris: ["https://{{ .host }}/sso/OID/redirect/latchkey"],
              scopes: [openid, profile, email, groups], consent: implicit }
    fwdauth:{ when: "true", route_rules: [{ name: health, paths: ["/health"], mode: public },
                                          { name: mobile-api, paths: ["/Users/*","/Items/*","/Sessions/*"], require_header: Authorization,
                                            mode: app_native, verifier: upstream_introspect }] }
setup:                           # rendered as the final wizard step ("paste this into the app")
  markdown: |
    **Jellyfin → Dashboard → Plugins → LDAP-Auth**
    - Server: `latchkey` · Port `636` · Secure LDAP ✔
    - Bind user: `{{ .ldap.bind_dn }}` · Password: `{{ .ldap.bind_secret }}` *(shown once)*
    - Base DN: `{{ .ldap.users_dn }}` · User filter: `(objectClass=latchkeyUser)`
    - Admin filter: `(memberOf=cn=admins,{{ .ldap.groups_dn }})`
```
### Built-in set (v1)
| Blueprint | Default protocol | Notes |
|---|---|---|
| generic-fwdauth | fwdauth | Any web app with no SSO support |
| generic-oidc | oidc | Any OIDC-capable app |
| jellyfin | ldap / oidc (SSO plugin) | account_key=username |
| grafana | oidc (role mapping → Grafana roles via `groups`) | Viewer/Editor/Admin |
| gitea | oidc only (no gate by default); if gated → ships route rules for API, git-http, LFS, OAuth-CLI | admin group claim; `gt`/`tea`/git work out of the box |
| portainer | oidc | |
| bookstack | oidc | |
| vaultwarden | fwdauth for admin panel only + SSO when supported | Warns that the vault still needs a master password |
| seafile | oidc | |
| filebrowser | fwdauth with header auth (`Remote-User`) | account_key=username |
| syncthing / adguard / uptime-kuma / prometheus / registry-ui | fwdauth | |
| registry | fwdauth with route rule `/v2/*` → `latchkey_token` or `latchkey_app_password` | `docker login` with an app password |

The set mirrors the services in `server-configs/services.conf`.

## 2. Access profiles
A named bundle of grants plus group memberships that can be applied to a user or group in one click. Profiles can be **linked**, so later edits propagate (grants carry `source_profile_id` and `managed_by: profile:<id>`), or **copied**, which makes a one-off copy.
```yaml
kind: AccessProfile
metadata: { slug: guest, name: "Guest (30 days, tailnet)" }
spec:
  groups: [guests]
  grants:
    - { app: jellyfin, roles: [viewer] }
    - { app: melora, roles: [user] }
  conditions: { network.zone: { in: [tailnet] } }
  ttl: 30d                      # → expires_at on resulting grants/memberships
```
Built-in profiles: **Admin** (owner of the latchkey app plus admin on every app), **Family** (viewer on media apps), **Guest** (as above).

## 3. Invite templates
```yaml
kind: InviteTemplate
metadata: { slug: family-invite, name: "Invite family member" }
spec:
  profile: family
  link_ttl: 7d
  max_uses: 1
  require: { mfa: false, passkey_suggested: true }
  username_hint: "{{ first | lower }}"
```
Flow:
1. The admin clicks "Invite" and picks the template. Entering an email is optional.
2. Latchkey creates a link and shows a QR code.
3. The invitee picks a username and sets a password or passkey.
4. The user is created with the profile applied.
5. An audit event is written.

## Quick actions (built on templates)
The Home screen and the command palette (`⌘K`) offer:
- "Gate a new service"
- "Invite someone"
- "Give X access to Y"
- "Temporarily lock an app to the tailnet"
- "Rotate secrets for app"
- "Disable user everywhere"

Each quick action is a pre-filled form that results in one API call.

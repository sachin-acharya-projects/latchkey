# 12: Configuration and GitOps

## Static config (bootstrap)
The TOML file is optional (`-config` or `$LATCH_CONFIG_FILE`). Every key can be set or overridden with `LATCH_<SECTION>_<KEY>`, for example `LATCH_DATABASE_PASSWORD_FILE`. List values in env vars are comma- or space-separated, and empty env values are ignored. Unknown keys in the file are an error, which catches typos. The loader is in `internal/config`.
```toml
[server]
external_url   = "https://auth.home.example"
http_listen    = ":9000"
trusted_proxies = ["172.16.0.0/12"]
cookie_domain  = "home.example"

[database]
# Either the parts (how server-configs provisions every service)…
host          = "postgres"
port          = 5432
name          = "latchkey_db"                   # LATCH_DATABASE_NAME, from services.env
user          = "latchkey_user"                 # LATCH_DATABASE_USER, from services.env
password_file = "/run/secrets/latchkey_db_password"
sslmode       = "disable"                       # internal Docker network
# …or a full DSN: dsn = "sqlite:///data/latchkey.db" / dsn_file = "/run/secrets/…"
# …or nothing at all: Latchkey then uses SQLite at <data_dir>/latchkey.db
data_dir      = "/var/lib/latchkey"               # LATCH_DATA_DIR; the image default (a volume)

[security]
master_key_file = "/run/secrets/latchkey_master_key"

[features]
ldap      = false
saml      = false
scim      = false
docker_discovery = false                      # needs docker socket (read-only) or socket-proxy

[ldap]
listen = ":3389"
tls_listen = ":636"
base_dn = "dc=home,dc=example"

[bootstrap]                                   # first run only
admin_username = "sachin"
admin_password_file = "/run/secrets/latchkey_bootstrap_password"
gitops_file = "/config/latchkey.yaml"         # optional, applied at boot if set
gitops_mode = "apply"                         # apply | plan-only | off
```

## Declarative state: `latchkey.yaml`
This is a multi-document YAML file, or a directory of files.
```yaml
apiVersion: latchkey/v1
kind: NetworkZone
metadata: { slug: tailnet }
spec: { cidrs: ["100.64.0.0/10"] }
---
kind: Group
metadata: { slug: family }
spec: { name: Family }
---
kind: App
metadata: { slug: jellyfin }
spec:
  blueprint: jellyfin
  inputs: { host: "jellyfin.${CUSTOM_DNS}", protocol: ldap }
  access_rules: { zones: [lan, tailnet] }
---
kind: Grant
spec: { principal: group:family, app: jellyfin, roles: [viewer] }
---
kind: User
metadata: { slug: alice }
spec:
  email: alice@example.com
  groups: [family]
  identities: { jellyfin: alice-k }
  password_file: /run/secrets/alice_initial   # optional; else invite link printed
```
- `${VAR}` placeholders are expanded from the environment, which matches the server-configs `.env`.
- Secrets are only ever `*_file` references or `env:` references.

## Semantics
- **Identity of an object:** `kind` + `metadata.slug`. Grants have no slug, so their key is `(principal, app, roles-hash)`, or an explicit `metadata.slug`.
- **Ownership:** objects created by apply get `managed_by: gitops`. Apply **only deletes objects it manages** (prune). Objects created in the UI are left alone unless `--adopt` is passed.
- **Plan output** is a Terraform-like diff, including an **access impact summary** from the simulator: "+2 users gain jellyfin:viewer".
- **Apply** runs in one transaction with optimistic version checks, then emits events. A failure rolls everything back.
- **Drift:** `latch plan` shows UI edits made to gitops-managed objects. The UI warns before editing a managed object ("This is managed by git. Detach?").

## CLI
```
latch serve
latch migrate [up|status]
latch plan   -f latchkey.yaml
latch apply  -f latchkey.yaml [--prune] [--adopt] [--auto-approve]
latch export [-o dir] [--include-users]
latch import authentik --url … --token-file … -o out.yaml
latch admin reset <user>          # prints one-time recovery link
latch admin create-owner
latch keys rotate [--signing|--master]
latch audit verify | export
latch explain <user> <app> [--zone tailnet --mfa]
latch user add|disable|invite …   # convenience; same API under the hood
latch version
```
Remote mode: `--server https://auth… --token-file …` makes the CLI talk to the REST API instead of the local DB, and it is the default when the CLI is run outside the container.

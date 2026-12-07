# 13: Operations

## Deployment in server-configs
**Ready-made:** `deploy/server-configs/0001-add-latchkey.patch` adds everything below (side by side with Authentik on `auth2.<domain>`, containers `latchkey` and `latchkey-console`) plus a runbook (`docs/latchkey.md` in server-configs). Apply it on a branch: `git switch -c feat/latchkey && git am <path>/0001-add-latchkey.patch`.

Verified on 2026-12-05 against `~/Desktop/project-list/server-configs`. Latchkey follows the conventions every other service there uses:
- The DB name and user come from `services.conf`, which `make init` turns into `services.env`.
- Each secret is a file in `secrets/`, mounted at `/run/secrets/<name>`.
- The shared Postgres 17 runs on the external network `db_net`.
- Caddy reaches services on `proxy_net`, and snippets are labels on the `caddy` service.

### 1. `services.conf`
```ini
[latchkey]
portal_name        = Latchkey
portal_category    = Security
portal_icon        = shield
portal_description = Identity provider, SSO and access control for every service
engine             = postgres
db                 = latchkey_db
user               = latchkey_user
secret             = latchkey_db_password
env_name.db        = LATCH_DATABASE_NAME
env_name.user      = LATCH_DATABASE_USER
env.LATCH_SERVER_EXTERNAL_URL   = https://auth.${CUSTOM_DNS}
env.LATCH_SERVER_COOKIE_DOMAIN  = ${CUSTOM_DNS}
env.LATCH_BOOTSTRAP_ADMIN_EMAIL = admin@${CUSTOM_DNS}
env.LATCH_LOG_LEVEL             = info
secret.master_key  = latchkey_master_key||Master key for secrets-at-rest encryption (any random string, 32+ chars)
secret.bootstrap   = latchkey_bootstrap_password||Initial admin password for Latchkey
```
`make secrets` generates the three secret files with `gen_password`. Latchkey accepts any random string of 32 characters or more as the master key, so no special format is needed. `make db-init` (or the manual `CREATE USER` / `CREATE DATABASE … OWNER` step from `docs/authentik.md` on an existing cluster) creates `latchkey_db`, owned by `latchkey_user`. The schema is created by Latchkey itself at startup.

**Every container loads the shared `services.env`.** Latchkey reads only `LATCH_*` variables, so the other services' variables are ignored. In the other direction, `LATCH_*` names don't collide with anything.

### 2. `docker-compose.yml`
```yaml
secrets:
  latchkey_db_password:
    file: ./secrets/latchkey_db_password
  latchkey_master_key:
    file: ./secrets/latchkey_master_key
  latchkey_bootstrap_password:
    file: ./secrets/latchkey_bootstrap_password

services:
  latchkey:
    <<: *default-service            # restart, .env + services.env, logging, 1g/1cpu, no-new-privileges
    image: ghcr.io/sachin-acharya-projects/latchkey:${LATCHKEY_TAG:-0.1.0}
    container_name: latchkey
    read_only: true
    user: "1000:1000"   # must own secrets/ (chmod 600); compose file secrets keep host ownership
    cap_drop: [ALL]
    environment:
      LATCH_DATABASE_HOST: postgres
      LATCH_DATABASE_PASSWORD_FILE: /run/secrets/latchkey_db_password
      LATCH_SECURITY_MASTER_KEY_FILE: /run/secrets/latchkey_master_key
      LATCH_BOOTSTRAP_ADMIN_PASSWORD_FILE: /run/secrets/latchkey_bootstrap_password
      LATCH_BOOTSTRAP_GITOPS_FILE: /config/latchkey.yaml   # optional
    secrets: [latchkey_db_password, latchkey_master_key, latchkey_bootstrap_password]
    volumes:
      - ./latchkey/latchkey.yaml:/config/latchkey.yaml:ro  # optional GitOps state
    depends_on:
      postgres:
        condition: service_healthy
    networks: [proxy_net, auth_net, db_net]
    labels:
      caddy: auth.${CUSTOM_DNS}
      caddy.reverse_proxy: "{{upstreams 9000}}"
    healthcheck:
      <<: *health-default
      test: ["CMD", "/latch", "health"]   # the image has no shell; `latch health` checks /ready
      start_period: 15s
```
Notes:
- **Don't publish port 9000** (no `ports:` entry). Reach Latchkey only through Caddy, as with Authentik today. Docker delivers published-port traffic from its gateway address (`172.x`), which is inside the default trusted-proxy ranges, so a direct client could forge `X-Forwarded-For`. If a port must be published, narrow `LATCH_SERVER_TRUSTED_PROXIES` to Caddy's address.
- **First owner:** `docker exec -it latchkey /latch admin create-owner -username <you>` prints an API key once. The running server picks it up within about 5 seconds.
- **No Redis and no worker container**, unlike Authentik's three containers (server, worker, redis).
- The default trusted proxies are `10.0.0.0/8 172.16.0.0/12 192.168.0.0/16`, the same as `AUTHENTIK_TRUSTED_PROXIES` today. Override them with `LATCH_SERVER_TRUSTED_PROXIES`.
- `mem_limit: 1g` from the default anchor is plenty; the target is to idle at 64 MB or less.
- During migration both systems run side by side. Latchkey then uses `auth2.${CUSTOM_DNS}` until it takes over `auth.${CUSTOM_DNS}`.

### 2b. Optional admin console (separate container)
```yaml
  latchkey-console:
    <<: *default-service
    image: ghcr.io/sachin-acharya-projects/latchkey-console:${LATCHKEY_TAG:-0.1.0}
    read_only: true
    networks: [proxy_net]
    tmpfs: [/tmp]
    labels:
      caddy: auth.${CUSTOM_DNS}
      caddy.handle: /console/*                       # keep the /console prefix (the app is built for it)
      caddy.handle.reverse_proxy: "{{upstreams 8080}}"
```
The console is same-origin with the API (`auth.${CUSTOM_DNS}/console/` and `auth.${CUSTOM_DNS}/api/`), so no CORS is needed. Delete this service once the external admin panel takes over; nothing else changes.

**Without Postgres:** omit every `LATCH_DATABASE_*` variable and mount a volume at `/var/lib/latchkey`. Latchkey then uses SQLite there and says so in its log.

### 3. Caddy snippet (labels on the `caddy` service, next to `caddy_0: (authentik-auth)`)
```yaml
      # Latchkey forward-auth gate. Services opt in with `caddy.import: latchkey-auth`.
      caddy_1: (latchkey-auth)
      caddy_1.forward_auth: http://latchkey:9000
      caddy_1.forward_auth.uri: /fwd/verify
      caddy_1.forward_auth.copy_headers: Remote-User Remote-User-Id Remote-Email Remote-Name Remote-Groups Remote-Roles
```
Unlike Authentik, no `/outpost.goauthentik.io/*` route is needed, because login happens on `auth.${CUSTOM_DNS}` itself. Services move over by changing `caddy.import: authentik-auth` to `caddy.import: latchkey-auth`. That includes the Vaultwarden-style `caddy.handle_0.import` for path-scoped gating.

> **Security check: verified 2026-12-05 with Caddy 2.11.** Latchkey always sets every identity header on a `200`. A client-supplied `Remote-User: admin` (or `Remote-Email`, even when Latchkey's value is empty) never reached the upstream. Re-run this check when upgrading Caddy.

### 4. Backups and restore
- `latchkey_db` sits on the shared Postgres, so the existing nightly dump covers it. No `backup.volumes` entry is needed, because Latchkey keeps no state on disk.
- `secrets/latchkey_master_key` **must** be backed up with the other secrets. Without it, encrypted client secrets and keys can't be recovered.

**Docker discovery (optional):** read-only access through a `docker-socket-proxy` (containers:read). The label `latchkey.blueprint: jellyfin` on a container makes it show up as a suggested app.

## Migrating from Authentik (runbook)
1. **Stage 0: run side by side.**
   - Deploy Latchkey on `auth2.${CUSTOM_DNS}` with an empty config.
   - Run `latch import authentik --url https://auth.${CUSTOM_DNS} --token-file … -o import.yaml`, which maps:
     - users → User (passwords **cannot** be migrated, so each user gets an invite link)
     - groups → Group
     - proxy providers and applications → App plus fwdauth
     - OAuth2 providers → App plus oidc, **keeping the client_id and secret** where possible
     - bindings → Grant
     - the domain-level provider → a catch-all App, flagged for review
   - Review `import.yaml` and run `latch apply`.
2. **Stage 1: switch one service.**
   - Change one low-risk service (for example uptime-kuma) to `latchkey-auth`.
   - Users sign in, set their password or passkey, and verify.
3. **Stage 2: switch the OIDC apps** one at a time. Update the issuer and endpoint URLs in each app, using the setup snippet. Check that the user mapping keeps existing accounts (same `preferred_username` or email).
4. **Stage 3: flip all the forward-auth labels** and move `auth.${CUSTOM_DNS}` to Latchkey.
5. **Stage 4: decommission Authentik.** Keep its DB dump for 30 days.

Rollback: revert the label commit. Authentik keeps running until stage 4.

## Backups and disaster recovery
- **DB:** covered by the existing nightly Postgres dump (see above).
- **Master key:** it lives in `secrets/`, which is already part of the backup flow. **Without it, encrypted secrets can't be recovered.** Document an offline copy (the vaultwarden entry).
- **Restore test:** restore the DB and the master key, then run `latch audit verify` and `latch migrate status`.
- **Lost admin:** `docker exec latchkey /latch admin reset sachin`.

## Observability
- `/metrics` (Prometheus): request rates and latencies per protocol, decision counts by result, login success and failure, session counts, outbox lag, SCIM errors, cache hit ratio, key age.
- **Logs:** JSON through slog, collected by the existing Loki. Audit events carry `log_type=audit`.
- **Tracing:** OpenTelemetry OTLP, optional.
- **Health:** `/health` (liveness) and `/ready` (DB reachable, migrations applied, keyring loaded).
- **Uptime Kuma:** monitor `https://auth.${CUSTOM_DNS}/health`.
- **Grafana:** ship a dashboard JSON in `deploy/grafana/`.

## Upgrades
- Semver releases. Migrations are forward-only and run automatically at startup (with an opt-out). Each release notes which migrations it adds.
- Destructive migrations use expand/contract across two releases, so a rollback one release back stays safe.
- `latch migrate status` is printed in `/version`.

## Capacity (home scale)
Fewer than 100 users, fewer than 50 apps, and fewer than 50 req/s on forward-auth. SQLite would be enough, but Postgres is used because it already exists.

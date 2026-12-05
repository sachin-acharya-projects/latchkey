# 13: Operations

## Deployment in server-configs (target state)
**`docker-compose.yml`:** this replaces the `authentik-server` and `authentik-worker` services.
```yaml
latchkey:
  image: ghcr.io/<owner>/latchkey:<version>
  restart: unless-stopped
  read_only: true
  user: "65532:65532"
  cap_drop: [ALL]
  environment:
    LATCH_SERVER_EXTERNAL_URL: https://auth.${CUSTOM_DNS}
    LATCH_SERVER_COOKIE_DOMAIN: ${CUSTOM_DNS}
    LATCH_FEATURES_LDAP: "true"
  secrets: [latchkey_dsn, latchkey_master_key, latchkey_bootstrap_password]
  volumes:
    - ./latchkey/latchkey.yaml:/config/latchkey.yaml:ro
  depends_on: [postgres]
  labels:
    caddy: auth.${CUSTOM_DNS}
    caddy.reverse_proxy: "{{upstreams 9000}}"
  healthcheck:
    test: ["CMD", "/latch", "health"]
```
**`services.conf`:**
```ini
[latchkey]
portal_name        = Latchkey
portal_category    = Security
portal_icon        = shield
engine             = postgres
db                 = latchkey_db
user               = latchkey_user
secret             = latchkey_db_password
secret.master_key  = latchkey_master_key||Master key for secrets-at-rest encryption
secret.bootstrap   = latchkey_bootstrap_password||Initial admin password
```
**Caddy:** define the `(latchkey-auth)` snippet (see [forward-auth](07-protocols/forward-auth.md)) where `(authentik-auth)` is defined today. Then each gated service changes its label to `caddy.import: latchkey-auth`.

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
- **DB:** the existing nightly Postgres dump (server-configs already dumps every DB on the shared Postgres).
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

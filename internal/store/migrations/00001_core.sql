-- +goose Up
-- Portable schema. Type tokens are replaced per dialect by migrate.go:
--   {{JSON}} {{TS}} {{BOOL}} {{BYTES}} {{SERIAL_PK}}
-- Every tenant-scoped table carries realm_id (ADR-0007). Lists and maps are
-- JSON columns so the same SQL works on Postgres and SQLite (ADR-0003).

CREATE TABLE realms (
    id         TEXT PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    created_at {{TS}} NOT NULL
);

CREATE TABLE users (
    id              TEXT PRIMARY KEY,
    realm_id        TEXT NOT NULL REFERENCES realms(id),
    username        TEXT NOT NULL,
    username_key    TEXT NOT NULL,              -- normalized form; uniqueness key
    email           TEXT,
    email_key       TEXT,
    email_verified  {{BOOL}} NOT NULL DEFAULT FALSE,
    display_name    TEXT NOT NULL DEFAULT '',
    given_name      TEXT NOT NULL DEFAULT '',
    family_name     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL CHECK (status IN ('invited','active','disabled','locked')),
    attributes      {{JSON}} NOT NULL,
    last_login_at   {{TS}},
    disabled_reason TEXT,
    managed_by      TEXT,
    version         INTEGER NOT NULL DEFAULT 1,
    created_at      {{TS}} NOT NULL,
    updated_at      {{TS}} NOT NULL,
    UNIQUE (realm_id, username_key),
    UNIQUE (realm_id, email_key)
);

CREATE TABLE groups (
    id          TEXT PRIMARY KEY,
    realm_id    TEXT NOT NULL REFERENCES realms(id),
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    parent_id   TEXT REFERENCES groups(id) ON DELETE SET NULL,
    managed_by  TEXT,
    version     INTEGER NOT NULL DEFAULT 1,
    created_at  {{TS}} NOT NULL,
    updated_at  {{TS}} NOT NULL,
    UNIQUE (realm_id, slug)
);

CREATE TABLE group_members (
    group_id   TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    added_by   TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT 'manual',
    expires_at {{TS}},
    created_at {{TS}} NOT NULL,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX group_members_user ON group_members(user_id);

CREATE TABLE service_accounts (
    id          TEXT PRIMARY KEY,
    realm_id    TEXT NOT NULL REFERENCES realms(id),
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    disabled    {{BOOL}} NOT NULL DEFAULT FALSE,
    managed_by  TEXT,
    version     INTEGER NOT NULL DEFAULT 1,
    created_at  {{TS}} NOT NULL,
    updated_at  {{TS}} NOT NULL,
    UNIQUE (realm_id, slug)
);

CREATE TABLE apps (
    id                TEXT PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms(id),
    slug              TEXT NOT NULL,
    name              TEXT NOT NULL,
    icon              TEXT NOT NULL DEFAULT '',
    launch_url        TEXT NOT NULL DEFAULT '',
    description       TEXT NOT NULL DEFAULT '',
    category          TEXT NOT NULL DEFAULT '',
    blueprint         TEXT,
    identity_template {{JSON}} NOT NULL,
    account_key       TEXT NOT NULL DEFAULT 'stable_id' CHECK (account_key IN ('username','stable_id','email')),
    allow_self_rename TEXT NOT NULL DEFAULT 'on' CHECK (allow_self_rename IN ('off','on','approval')),
    enabled           {{BOOL}} NOT NULL DEFAULT TRUE,
    managed_by        TEXT,
    version           INTEGER NOT NULL DEFAULT 1,
    created_at        {{TS}} NOT NULL,
    updated_at        {{TS}} NOT NULL,
    UNIQUE (realm_id, slug)
);

-- One row per host an app answers to (forward-auth resolution). The primary
-- key makes it impossible for two apps to claim the same host.
CREATE TABLE app_hosts (
    realm_id TEXT NOT NULL REFERENCES realms(id),
    host     TEXT NOT NULL,
    app_id   TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    PRIMARY KEY (realm_id, host)
);
CREATE INDEX app_hosts_app ON app_hosts(app_id);

CREATE TABLE app_actions (
    app_id      TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (app_id, name)
);

CREATE TABLE app_roles (
    id          TEXT PRIMARY KEY,
    app_id      TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    actions     {{JSON}} NOT NULL,
    is_default  {{BOOL}} NOT NULL DEFAULT FALSE,
    mappings    {{JSON}} NOT NULL,
    UNIQUE (app_id, slug)
);

CREATE TABLE network_zones (
    id             TEXT PRIMARY KEY,
    realm_id       TEXT NOT NULL REFERENCES realms(id),
    slug           TEXT NOT NULL,
    name           TEXT NOT NULL,
    cidrs          {{JSON}} NOT NULL,
    trusted_header TEXT,
    managed_by     TEXT,
    version        INTEGER NOT NULL DEFAULT 1,
    created_at     {{TS}} NOT NULL,
    updated_at     {{TS}} NOT NULL,
    UNIQUE (realm_id, slug)
);

-- Custom, resource, boundary and guardrail policies. Grants are stored in
-- their own table and compiled into identity policies when policies load.
CREATE TABLE policies (
    id          TEXT PRIMARY KEY,
    realm_id    TEXT NOT NULL REFERENCES realms(id),
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('identity','resource','boundary','guardrail')),
    attached_to TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT 'custom',
    description TEXT NOT NULL DEFAULT '',
    statements  {{JSON}} NOT NULL,
    managed_by  TEXT,
    version     INTEGER NOT NULL DEFAULT 1,
    created_at  {{TS}} NOT NULL,
    updated_at  {{TS}} NOT NULL
);
CREATE INDEX policies_attach ON policies(realm_id, kind, attached_to);

CREATE TABLE grants (
    id                TEXT PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms(id),
    principal         TEXT NOT NULL,
    app_id            TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    roles             {{JSON}} NOT NULL,
    effect            TEXT NOT NULL CHECK (effect IN ('allow','deny')),
    conditions        {{JSON}} NOT NULL,
    expires_at        {{TS}},
    source_profile_id TEXT,
    created_by        TEXT NOT NULL DEFAULT '',
    managed_by        TEXT,
    version           INTEGER NOT NULL DEFAULT 1,
    created_at        {{TS}} NOT NULL,
    updated_at        {{TS}} NOT NULL
);
CREATE INDEX grants_principal ON grants(realm_id, principal);
CREATE INDEX grants_app ON grants(app_id);

-- Hash-chained, append-only audit log (docs/11-security.md).
CREATE TABLE audit_events (
    seq         {{SERIAL_PK}},
    realm_id    TEXT NOT NULL,
    ts          {{TS}} NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id   TEXT NOT NULL DEFAULT '',
    ip          TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT '',
    data        {{JSON}} NOT NULL,
    prev_hash   {{BYTES}} NOT NULL,
    hash        {{BYTES}} NOT NULL
);
CREATE INDEX audit_target ON audit_events(realm_id, target_type, target_id);
CREATE INDEX audit_ts ON audit_events(realm_id, ts);

-- Transactional outbox (ADR-0013).
CREATE TABLE outbox (
    id              {{SERIAL_PK}},
    realm_id        TEXT NOT NULL,
    topic           TEXT NOT NULL,
    payload         {{JSON}} NOT NULL,
    idempotency_key TEXT UNIQUE,
    state           TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','done','dead')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at {{TS}} NOT NULL,
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      {{TS}} NOT NULL
);
CREATE INDEX outbox_due ON outbox(state, next_attempt_at);

-- +goose Down
DROP TABLE outbox;
DROP TABLE audit_events;
DROP TABLE grants;
DROP TABLE policies;
DROP TABLE network_zones;
DROP TABLE app_roles;
DROP TABLE app_actions;
DROP TABLE app_hosts;
DROP TABLE apps;
DROP TABLE service_accounts;
DROP TABLE group_members;
DROP TABLE groups;
DROP TABLE users;
DROP TABLE realms;

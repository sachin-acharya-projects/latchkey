-- +goose Up
-- Credentials: one row per password / TOTP / passkey / recovery code / app
-- password. secret holds a password hash (argon2id PHC string as bytes), an
-- encrypted TOTP secret, or a recovery-code hash; public_data holds
-- non-secret details (TOTP last step, passkey public key, ...).
CREATE TABLE credentials (
    id           TEXT PRIMARY KEY,
    realm_id     TEXT NOT NULL REFERENCES realms(id),
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type         TEXT NOT NULL CHECK (type IN ('password','totp','webauthn','recovery','app_password')),
    label        TEXT NOT NULL DEFAULT '',
    secret       {{BYTES}},
    public_data  {{JSON}} NOT NULL,
    app_id       TEXT REFERENCES apps(id) ON DELETE CASCADE,
    confirmed    {{BOOL}} NOT NULL DEFAULT TRUE,
    last_used_at {{TS}},
    created_at   {{TS}} NOT NULL
);
CREATE INDEX credentials_user ON credentials(user_id, type);

-- Browser sessions (SSO). Only a hash of the cookie value is stored.
CREATE TABLE sessions (
    id              TEXT PRIMARY KEY,
    realm_id        TEXT NOT NULL REFERENCES realms(id),
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      {{BYTES}} NOT NULL UNIQUE,
    auth_time       {{TS}} NOT NULL,
    amr             {{JSON}} NOT NULL,
    acr             TEXT NOT NULL,
    ip              TEXT NOT NULL DEFAULT '',
    user_agent      TEXT NOT NULL DEFAULT '',
    created_at      {{TS}} NOT NULL,
    last_seen_at    {{TS}} NOT NULL,
    expires_at      {{TS}} NOT NULL,
    idle_expires_at {{TS}} NOT NULL,
    revoked_at      {{TS}}
);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX sessions_expiry ON sessions(expires_at);

-- Login throttling counters, keyed by "acct:<user>", "ip:<addr>" and
-- "pair:<addr>|<user>" (docs/06-authentication.md). Shared by all instances.
CREATE TABLE auth_throttle (
    key             TEXT PRIMARY KEY,
    failures        INTEGER NOT NULL,
    next_allowed_at {{TS}} NOT NULL,
    updated_at      {{TS}} NOT NULL
);

-- +goose Down
DROP TABLE auth_throttle;
DROP TABLE sessions;
DROP TABLE credentials;

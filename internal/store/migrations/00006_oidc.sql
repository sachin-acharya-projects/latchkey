-- +goose Up
-- OIDC/OAuth2 client of an app (one per app).
CREATE TABLE oidc_clients (
    app_id         TEXT PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    realm_id       TEXT NOT NULL REFERENCES realms(id),
    client_id      TEXT NOT NULL UNIQUE,
    secret_hash    {{BYTES}},                 -- NULL for public clients (PKCE only)
    public         {{BOOL}} NOT NULL DEFAULT FALSE,
    redirect_uris  {{JSON}} NOT NULL,
    logout_uris    {{JSON}} NOT NULL,
    created_at     {{TS}} NOT NULL,
    updated_at     {{TS}} NOT NULL
);

-- Authorization requests between /authorize and the code exchange.
CREATE TABLE oidc_auth_requests (
    id             TEXT PRIMARY KEY,
    realm_id       TEXT NOT NULL,
    client_id      TEXT NOT NULL,
    data           {{JSON}} NOT NULL,          -- the validated request (redirect, scopes, nonce, PKCE, ...)
    user_id        TEXT,
    auth_time      {{TS}},
    amr            {{JSON}} NOT NULL,
    done           {{BOOL}} NOT NULL DEFAULT FALSE,
    code_hash      {{BYTES}} UNIQUE,
    expires_at     {{TS}} NOT NULL,
    created_at     {{TS}} NOT NULL
);
CREATE INDEX oidc_auth_requests_expiry ON oidc_auth_requests(expires_at);

-- Issued tokens. Access tokens are looked up by id (the opaque token
-- encrypts it); refresh tokens by hash. family_id links a refresh chain so
-- reuse of a rotated token revokes the whole chain.
CREATE TABLE oidc_tokens (
    id           TEXT PRIMARY KEY,
    realm_id     TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('access','refresh')),
    token_hash   {{BYTES}} UNIQUE,
    family_id    TEXT NOT NULL,
    client_id    TEXT NOT NULL,
    user_id      TEXT NOT NULL,
    scopes       {{JSON}} NOT NULL,
    audience     {{JSON}} NOT NULL,
    amr          {{JSON}} NOT NULL,
    auth_time    {{TS}} NOT NULL,
    expires_at   {{TS}} NOT NULL,
    used_at      {{TS}},                       -- refresh: when it was rotated
    revoked_at   {{TS}},
    created_at   {{TS}} NOT NULL
);
CREATE INDEX oidc_tokens_user ON oidc_tokens(user_id, client_id);
CREATE INDEX oidc_tokens_family ON oidc_tokens(family_id);
CREATE INDEX oidc_tokens_expiry ON oidc_tokens(expires_at);

-- +goose Down
DROP TABLE oidc_tokens;
DROP TABLE oidc_auth_requests;
DROP TABLE oidc_clients;

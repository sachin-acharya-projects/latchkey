-- +goose Up
-- Static API keys for automation and the future admin panel (docs/08-api.md).
-- Format: lkk_<prefix>_<secret>. Only a SHA-256 of the secret is stored; the
-- secret has 256 bits of entropy, so a slow hash is unnecessary.
CREATE TABLE api_keys (
    id           TEXT PRIMARY KEY,
    realm_id     TEXT NOT NULL REFERENCES realms(id),
    owner        TEXT NOT NULL,               -- user:<id> | sa:<slug>
    name         TEXT NOT NULL,
    prefix       TEXT NOT NULL UNIQUE,        -- public lookup id
    secret_hash  {{BYTES}} NOT NULL,
    scopes       {{JSON}} NOT NULL,           -- action globs; empty = no extra limit
    expires_at   {{TS}},
    last_used_at {{TS}},
    revoked_at   {{TS}},
    created_by   TEXT NOT NULL DEFAULT '',
    created_at   {{TS}} NOT NULL
);
CREATE INDEX api_keys_owner ON api_keys(realm_id, owner);

-- +goose Down
DROP TABLE api_keys;

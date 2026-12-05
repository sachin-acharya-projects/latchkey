-- +goose Up
-- Token signing keys (OIDC, SAML later). Private keys are encrypted with a
-- sub-key of the master key (crypto.Box, context "signing_key:<kid>").
CREATE TABLE signing_keys (
    kid          TEXT PRIMARY KEY,
    realm_id     TEXT NOT NULL REFERENCES realms(id),
    alg          TEXT NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('next','active','retired')),
    private_enc  {{BYTES}} NOT NULL,
    created_at   {{TS}} NOT NULL,
    activated_at {{TS}},
    retire_after {{TS}}
);
CREATE INDEX signing_keys_realm ON signing_keys(realm_id, state);

-- +goose Down
DROP TABLE signing_keys;

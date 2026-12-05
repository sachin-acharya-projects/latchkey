-- +goose Up
-- Per-app forward-auth route rules (ADR-0015): which requests use browser
-- sessions, Latchkey tokens, the app's own credentials, or no sign-in.
CREATE TABLE app_route_rules (
    app_id         TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    position       INTEGER NOT NULL,
    name           TEXT NOT NULL,
    paths          {{JSON}} NOT NULL,   -- globs on the request path ("/api/*")
    methods        {{JSON}} NOT NULL,   -- empty = any method
    require_header TEXT NOT NULL DEFAULT '', -- rule only matches when this header is present
    zones          {{JSON}} NOT NULL,   -- empty = any zone
    mode           TEXT NOT NULL CHECK (mode IN ('session','public','latchkey_token','app_native')),
    verifier       TEXT NOT NULL DEFAULT '' CHECK (verifier IN ('','passthrough','upstream_introspect')),
    unmapped       TEXT NOT NULL DEFAULT 'deny' CHECK (unmapped IN ('deny','pass')),
    PRIMARY KEY (app_id, position)
);

-- How app_native/upstream_introspect checks an app's own credential.
CREATE TABLE app_native_auth (
    app_id          TEXT PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    introspect_url  TEXT NOT NULL,   -- e.g. http://gitea:3000/api/v1/user
    user_field      TEXT NOT NULL,   -- JSON field holding the username, e.g. "login"
    cache_seconds   INTEGER NOT NULL DEFAULT 60,
    negative_seconds INTEGER NOT NULL DEFAULT 10
);

-- +goose Down
DROP TABLE app_native_auth;
DROP TABLE app_route_rules;

-- +goose Up
-- Profile pictures: one normalized 256×256 JPEG per user (re-encoded, so no
-- EXIF/GPS metadata survives). users.avatar_at changes on every update and
-- doubles as a cache-busting version.
CREATE TABLE user_avatars (
    user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    image      {{BYTES}} NOT NULL,
    updated_at {{TS}} NOT NULL
);
ALTER TABLE users ADD COLUMN avatar_at {{TS}};

-- +goose Down
ALTER TABLE users DROP COLUMN avatar_at;
DROP TABLE user_avatars;

package store

import (
	"context"
	"time"
)

// APIKey is a stored API key (the secret itself is never stored).
type APIKey struct {
	ID         string
	RealmID    string
	Owner      string
	Name       string
	Prefix     string
	SecretHash []byte
	Scopes     []string
	ExpiresAt  *time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	CreatedBy  string
	CreatedAt  time.Time
}

const apiKeyCols = `id, realm_id, owner, name, prefix, secret_hash, scopes, expires_at, last_used_at, revoked_at, created_by, created_at` //nolint:gosec // column names, not a credential

func scanAPIKey(row interface{ Scan(...any) error }) (APIKey, error) {
	var k APIKey
	var sc JSON[[]string]
	err := row.Scan(&k.ID, &k.RealmID, &k.Owner, &k.Name, &k.Prefix, &k.SecretHash, &sc, &k.ExpiresAt, &k.LastUsedAt, &k.RevokedAt, &k.CreatedBy, &k.CreatedAt)
	k.Scopes = sc.V
	if k.Scopes == nil {
		k.Scopes = []string{}
	}
	return k, mapErr(err)
}

// CreateAPIKey inserts a key.
func (q *Queries) CreateAPIKey(ctx context.Context, k *APIKey) error {
	if k.ID == "" {
		k.ID = NewID()
	}
	if k.Scopes == nil {
		k.Scopes = []string{}
	}
	k.CreatedAt = q.now()
	_, err := q.q.ExecContext(ctx, `INSERT INTO api_keys (`+apiKeyCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		k.ID, k.RealmID, k.Owner, k.Name, k.Prefix, k.SecretHash, J(k.Scopes), utc(k.ExpiresAt), utc(k.LastUsedAt), utc(k.RevokedAt), k.CreatedBy, k.CreatedAt)
	return mapErr(err)
}

// GetAPIKeyByPrefix loads a key by its public prefix (any realm).
func (q *Queries) GetAPIKeyByPrefix(ctx context.Context, prefix string) (APIKey, error) {
	return scanAPIKey(q.q.QueryRowContext(ctx, `SELECT `+apiKeyCols+` FROM api_keys WHERE prefix=$1`, prefix))
}

// ListAPIKeys lists a realm's keys, optionally for one owner.
func (q *Queries) ListAPIKeys(ctx context.Context, realm, owner string) ([]APIKey, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+apiKeyCols+` FROM api_keys WHERE realm_id=$1 AND ($2='' OR owner=$2) ORDER BY created_at`, realm, owner)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanAPIKey)
}

// RevokeAPIKey marks a key revoked.
func (q *Queries) RevokeAPIKey(ctx context.Context, realm, id string) error {
	res, err := q.q.ExecContext(ctx, `UPDATE api_keys SET revoked_at=$1 WHERE realm_id=$2 AND id=$3 AND revoked_at IS NULL`, q.now(), realm, id)
	return checkOne(res, err, false)
}

// RevokeAPIKeysOf revokes every key of an owner (user deleted, SA disabled).
func (q *Queries) RevokeAPIKeysOf(ctx context.Context, realm, owner string) error {
	_, err := q.q.ExecContext(ctx, `UPDATE api_keys SET revoked_at=$1 WHERE realm_id=$2 AND owner=$3 AND revoked_at IS NULL`, q.now(), realm, owner)
	return mapErr(err)
}

// TouchAPIKey records use, at most once a minute per key.
func (q *Queries) TouchAPIKey(ctx context.Context, id string) error {
	now := q.now()
	_, err := q.q.ExecContext(ctx, `UPDATE api_keys SET last_used_at=$1 WHERE id=$2 AND (last_used_at IS NULL OR last_used_at < $3)`,
		now, id, now.Add(-time.Minute))
	return mapErr(err)
}

// CountUsers counts users in a realm (bootstrap detection).
func (q *Queries) CountUsers(ctx context.Context, realm string) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE realm_id=$1`, realm).Scan(&n)
	return n, mapErr(err)
}

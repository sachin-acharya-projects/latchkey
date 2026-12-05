package store

import (
	"context"
	"time"
)

// SigningKeyRow is a stored signing key; the private key is encrypted.
type SigningKeyRow struct {
	KID         string
	RealmID     string
	Alg         string
	State       string
	PrivateEnc  []byte
	CreatedAt   time.Time
	ActivatedAt *time.Time
	RetireAfter *time.Time
}

// ListSigningKeys returns a realm's keys.
func (q *Queries) ListSigningKeys(ctx context.Context, realm string) ([]SigningKeyRow, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT kid, realm_id, alg, state, private_enc, created_at, activated_at, retire_after
		FROM signing_keys WHERE realm_id=$1 ORDER BY created_at`, realm)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, func(r interface{ Scan(...any) error }) (SigningKeyRow, error) {
		var k SigningKeyRow
		return k, mapErr(r.Scan(&k.KID, &k.RealmID, &k.Alg, &k.State, &k.PrivateEnc, &k.CreatedAt, &k.ActivatedAt, &k.RetireAfter))
	})
}

// InsertSigningKey stores a new key.
func (q *Queries) InsertSigningKey(ctx context.Context, k SigningKeyRow) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO signing_keys (kid, realm_id, alg, state, private_enc, created_at, activated_at, retire_after)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, k.KID, k.RealmID, k.Alg, k.State, k.PrivateEnc,
		k.CreatedAt.UTC().Truncate(time.Microsecond), utc(k.ActivatedAt), utc(k.RetireAfter))
	return mapErr(err)
}

// UpdateSigningKeyState changes a key's state and times.
func (q *Queries) UpdateSigningKeyState(ctx context.Context, kid, state string, activatedAt, retireAfter *time.Time) error {
	res, err := q.q.ExecContext(ctx, `UPDATE signing_keys SET state=$1, activated_at=$2, retire_after=$3 WHERE kid=$4`,
		state, utc(activatedAt), utc(retireAfter), kid)
	return checkOne(res, err, false)
}

// DeleteSigningKey removes a key.
func (q *Queries) DeleteSigningKey(ctx context.Context, kid string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM signing_keys WHERE kid=$1`, kid)
	return checkOne(res, err, false)
}

// LockSigningKeys serializes rotations across instances (Postgres only;
// SQLite already serializes writers). Must be called inside Tx.
func (q *Queries) LockSigningKeys(ctx context.Context) error {
	if q.s.dialect != Postgres {
		return nil
	}
	if !q.inTx {
		return ErrNeedTx
	}
	_, err := q.q.ExecContext(ctx, `SELECT pg_advisory_xact_lock(7310586)`)
	return mapErr(err)
}

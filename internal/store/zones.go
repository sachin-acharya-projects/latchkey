package store

import (
	"context"
	"time"
)

// NetworkZone is a named set of CIDRs (lan, tailnet, ...).
type NetworkZone struct {
	ID            string
	RealmID       string
	Slug          string
	Name          string
	CIDRs         []string
	TrustedHeader *string
	ManagedBy     *string
	Version       int
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

const zoneCols = `id, realm_id, slug, name, cidrs, trusted_header, managed_by, version, created_at, updated_at`

func scanZone(row interface{ Scan(...any) error }) (NetworkZone, error) {
	var z NetworkZone
	var c JSON[[]string]
	err := row.Scan(&z.ID, &z.RealmID, &z.Slug, &z.Name, &c, &z.TrustedHeader, &z.ManagedBy, &z.Version, &z.CreatedAt, &z.UpdatedAt)
	z.CIDRs = c.V
	return z, mapErr(err)
}

// CreateZone inserts a zone. CIDRs must be validated by the caller.
func (q *Queries) CreateZone(ctx context.Context, z *NetworkZone) error {
	if z.ID == "" {
		z.ID = NewID()
	}
	if z.CIDRs == nil {
		z.CIDRs = []string{}
	}
	z.CreatedAt, z.UpdatedAt, z.Version = q.now(), q.now(), 1
	_, err := q.q.ExecContext(ctx, `INSERT INTO network_zones (`+zoneCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		z.ID, z.RealmID, z.Slug, z.Name, J(z.CIDRs), z.TrustedHeader, z.ManagedBy, z.Version, z.CreatedAt, z.UpdatedAt)
	return mapErr(err)
}

// ListZones lists a realm's zones by slug.
func (q *Queries) ListZones(ctx context.Context, realm string) ([]NetworkZone, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+zoneCols+` FROM network_zones WHERE realm_id=$1 ORDER BY slug`, realm)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanZone)
}

// UpdateZone writes mutable fields with a version check.
func (q *Queries) UpdateZone(ctx context.Context, z *NetworkZone) error {
	now := q.now()
	res, err := q.q.ExecContext(ctx, `UPDATE network_zones SET slug=$1, name=$2, cidrs=$3, trusted_header=$4, managed_by=$5,
		version=version+1, updated_at=$6 WHERE realm_id=$7 AND id=$8 AND version=$9`,
		z.Slug, z.Name, J(z.CIDRs), z.TrustedHeader, z.ManagedBy, now, z.RealmID, z.ID, z.Version)
	if err := checkOne(res, err, true); err != nil {
		return q.staleOrMissing(ctx, "network_zones", z.RealmID, z.ID, err)
	}
	z.Version++
	z.UpdatedAt = now
	return nil
}

// DeleteZone removes a zone.
func (q *Queries) DeleteZone(ctx context.Context, realm, id string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM network_zones WHERE realm_id=$1 AND id=$2`, realm, id)
	return checkOne(res, err, false)
}

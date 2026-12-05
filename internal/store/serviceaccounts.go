package store

import (
	"context"
	"time"
)

// ServiceAccount is a machine principal.
type ServiceAccount struct {
	ID          string
	RealmID     string
	Slug        string
	Name        string
	Description string
	Disabled    bool
	ManagedBy   *string
	Version     int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

const saCols = `id, realm_id, slug, name, description, disabled, managed_by, version, created_at, updated_at`

func scanSA(row interface{ Scan(...any) error }) (ServiceAccount, error) {
	var s ServiceAccount
	err := row.Scan(&s.ID, &s.RealmID, &s.Slug, &s.Name, &s.Description, &s.Disabled, &s.ManagedBy, &s.Version, &s.CreatedAt, &s.UpdatedAt)
	return s, mapErr(err)
}

// CreateServiceAccount inserts a service account.
func (q *Queries) CreateServiceAccount(ctx context.Context, s *ServiceAccount) error {
	if s.ID == "" {
		s.ID = NewID()
	}
	s.CreatedAt, s.UpdatedAt, s.Version = q.now(), q.now(), 1
	_, err := q.q.ExecContext(ctx, `INSERT INTO service_accounts (`+saCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		s.ID, s.RealmID, s.Slug, s.Name, s.Description, s.Disabled, s.ManagedBy, s.Version, s.CreatedAt, s.UpdatedAt)
	return mapErr(err)
}

// GetServiceAccountBySlug loads a service account by slug.
func (q *Queries) GetServiceAccountBySlug(ctx context.Context, realm, slug string) (ServiceAccount, error) {
	return scanSA(q.q.QueryRowContext(ctx, `SELECT `+saCols+` FROM service_accounts WHERE realm_id=$1 AND slug=$2`, realm, slug))
}

// ListServiceAccounts lists a realm's service accounts by slug.
func (q *Queries) ListServiceAccounts(ctx context.Context, realm string) ([]ServiceAccount, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+saCols+` FROM service_accounts WHERE realm_id=$1 ORDER BY slug`, realm)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanSA)
}

// UpdateServiceAccount writes mutable fields with a version check.
func (q *Queries) UpdateServiceAccount(ctx context.Context, s *ServiceAccount) error {
	now := q.now()
	res, err := q.q.ExecContext(ctx, `UPDATE service_accounts SET slug=$1, name=$2, description=$3, disabled=$4, managed_by=$5,
		version=version+1, updated_at=$6 WHERE realm_id=$7 AND id=$8 AND version=$9`,
		s.Slug, s.Name, s.Description, s.Disabled, s.ManagedBy, now, s.RealmID, s.ID, s.Version)
	if err := checkOne(res, err, true); err != nil {
		return q.staleOrMissing(ctx, "service_accounts", s.RealmID, s.ID, err)
	}
	s.Version++
	s.UpdatedAt = now
	return nil
}

// DeleteServiceAccount removes a service account.
func (q *Queries) DeleteServiceAccount(ctx context.Context, realm, id string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM service_accounts WHERE realm_id=$1 AND id=$2`, realm, id)
	return checkOne(res, err, false)
}

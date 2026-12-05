package store

import (
	"context"
	"time"
)

// PolicyRow is a stored policy. Statements are kept as raw JSON-compatible
// values; the core layer converts them to authz types and validates them.
type PolicyRow struct {
	ID          string
	RealmID     string
	Name        string
	Kind        string
	AttachedTo  string
	Source      string
	Description string
	Statements  []map[string]any
	ManagedBy   *string
	Version     int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

const policyCols = `id, realm_id, name, kind, attached_to, source, description, statements, managed_by, version, created_at, updated_at`

func scanPolicy(row interface{ Scan(...any) error }) (PolicyRow, error) {
	var p PolicyRow
	var st JSON[[]map[string]any]
	err := row.Scan(&p.ID, &p.RealmID, &p.Name, &p.Kind, &p.AttachedTo, &p.Source, &p.Description, &st, &p.ManagedBy, &p.Version, &p.CreatedAt, &p.UpdatedAt)
	p.Statements = st.V
	return p, mapErr(err)
}

// CreatePolicy inserts a policy.
func (q *Queries) CreatePolicy(ctx context.Context, p *PolicyRow) error {
	if p.ID == "" {
		p.ID = NewID()
	}
	if p.Source == "" {
		p.Source = "custom"
	}
	p.CreatedAt, p.UpdatedAt, p.Version = q.now(), q.now(), 1
	_, err := q.q.ExecContext(ctx, `INSERT INTO policies (`+policyCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		p.ID, p.RealmID, p.Name, p.Kind, p.AttachedTo, p.Source, p.Description, J(p.Statements), p.ManagedBy, p.Version, p.CreatedAt, p.UpdatedAt)
	return mapErr(err)
}

// GetPolicy loads a policy by id.
func (q *Queries) GetPolicy(ctx context.Context, realm, id string) (PolicyRow, error) {
	return scanPolicy(q.q.QueryRowContext(ctx, `SELECT `+policyCols+` FROM policies WHERE realm_id=$1 AND id=$2`, realm, id))
}

// ListPolicies lists all stored policies of a realm.
func (q *Queries) ListPolicies(ctx context.Context, realm string) ([]PolicyRow, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+policyCols+` FROM policies WHERE realm_id=$1 ORDER BY kind, attached_to, id`, realm)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanPolicy)
}

// UpdatePolicy writes mutable fields with a version check.
func (q *Queries) UpdatePolicy(ctx context.Context, p *PolicyRow) error {
	now := q.now()
	res, err := q.q.ExecContext(ctx, `UPDATE policies SET name=$1, kind=$2, attached_to=$3, source=$4, description=$5,
		statements=$6, managed_by=$7, version=version+1, updated_at=$8 WHERE realm_id=$9 AND id=$10 AND version=$11`,
		p.Name, p.Kind, p.AttachedTo, p.Source, p.Description, J(p.Statements), p.ManagedBy, now, p.RealmID, p.ID, p.Version)
	if err := checkOne(res, err, true); err != nil {
		return q.staleOrMissing(ctx, "policies", p.RealmID, p.ID, err)
	}
	p.Version++
	p.UpdatedAt = now
	return nil
}

// DeletePolicy removes a policy.
func (q *Queries) DeletePolicy(ctx context.Context, realm, id string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM policies WHERE realm_id=$1 AND id=$2`, realm, id)
	return checkOne(res, err, false)
}

// GrantRow is a stored grant (principal → app → roles).
type GrantRow struct {
	ID              string
	RealmID         string
	Principal       string
	AppID           string
	AppSlug         string // filled on reads
	Roles           []string
	Effect          string
	Conditions      map[string]any
	ExpiresAt       *time.Time
	SourceProfileID *string
	CreatedBy       string
	ManagedBy       *string
	Version         int
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

const grantSelect = `SELECT g.id, g.realm_id, g.principal, g.app_id, a.slug, g.roles, g.effect, g.conditions, g.expires_at,
	g.source_profile_id, g.created_by, g.managed_by, g.version, g.created_at, g.updated_at
	FROM grants g JOIN apps a ON a.id = g.app_id`

func scanGrant(row interface{ Scan(...any) error }) (GrantRow, error) {
	var g GrantRow
	var roles JSON[[]string]
	var conds JSON[map[string]any]
	err := row.Scan(&g.ID, &g.RealmID, &g.Principal, &g.AppID, &g.AppSlug, &roles, &g.Effect, &conds, &g.ExpiresAt,
		&g.SourceProfileID, &g.CreatedBy, &g.ManagedBy, &g.Version, &g.CreatedAt, &g.UpdatedAt)
	g.Roles, g.Conditions = roles.V, conds.V
	return g, mapErr(err)
}

// CreateGrant inserts a grant.
func (q *Queries) CreateGrant(ctx context.Context, g *GrantRow) error {
	if g.ID == "" {
		g.ID = NewID()
	}
	if g.Roles == nil {
		g.Roles = []string{}
	}
	if g.Conditions == nil {
		g.Conditions = map[string]any{}
	}
	g.CreatedAt, g.UpdatedAt, g.Version = q.now(), q.now(), 1
	_, err := q.q.ExecContext(ctx, `INSERT INTO grants (id, realm_id, principal, app_id, roles, effect, conditions, expires_at,
		source_profile_id, created_by, managed_by, version, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		g.ID, g.RealmID, g.Principal, g.AppID, J(g.Roles), g.Effect, J(g.Conditions), utc(g.ExpiresAt), g.SourceProfileID,
		g.CreatedBy, g.ManagedBy, g.Version, g.CreatedAt, g.UpdatedAt)
	return mapErr(err)
}

// GetGrant loads a grant by id.
func (q *Queries) GetGrant(ctx context.Context, realm, id string) (GrantRow, error) {
	return scanGrant(q.q.QueryRowContext(ctx, grantSelect+` WHERE g.realm_id=$1 AND g.id=$2`, realm, id))
}

// GrantFilter narrows ListGrants; empty fields match everything.
type GrantFilter struct {
	Principal string
	AppID     string
}

// ListGrants lists grants ordered by app slug then principal.
func (q *Queries) ListGrants(ctx context.Context, realm string, f GrantFilter) ([]GrantRow, error) {
	rows, err := q.q.QueryContext(ctx, grantSelect+` WHERE g.realm_id=$1 AND ($2='' OR g.principal=$2) AND ($3='' OR g.app_id=$3)
		ORDER BY a.slug, g.principal, g.id`, realm, f.Principal, f.AppID)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanGrant)
}

// UpdateGrant writes mutable fields with a version check.
func (q *Queries) UpdateGrant(ctx context.Context, g *GrantRow) error {
	now := q.now()
	res, err := q.q.ExecContext(ctx, `UPDATE grants SET principal=$1, app_id=$2, roles=$3, effect=$4, conditions=$5, expires_at=$6,
		source_profile_id=$7, managed_by=$8, version=version+1, updated_at=$9 WHERE realm_id=$10 AND id=$11 AND version=$12`,
		g.Principal, g.AppID, J(g.Roles), g.Effect, J(g.Conditions), utc(g.ExpiresAt), g.SourceProfileID, g.ManagedBy, now,
		g.RealmID, g.ID, g.Version)
	if err := checkOne(res, err, true); err != nil {
		return q.staleOrMissing(ctx, "grants", g.RealmID, g.ID, err)
	}
	g.Version++
	g.UpdatedAt = now
	return nil
}

// DeleteGrant removes a grant.
func (q *Queries) DeleteGrant(ctx context.Context, realm, id string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM grants WHERE realm_id=$1 AND id=$2`, realm, id)
	return checkOne(res, err, false)
}

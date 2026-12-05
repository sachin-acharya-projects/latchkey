package store

import (
	"context"
	"time"
)

// Group is a set of users. Nesting is at most one level (enforced by core).
type Group struct {
	ID          string
	RealmID     string
	Slug        string
	Name        string
	Description string
	ParentID    *string
	ManagedBy   *string
	Version     int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

const groupCols = `id, realm_id, slug, name, description, parent_id, managed_by, version, created_at, updated_at`

func scanGroup(row interface{ Scan(...any) error }) (Group, error) {
	var g Group
	err := row.Scan(&g.ID, &g.RealmID, &g.Slug, &g.Name, &g.Description, &g.ParentID, &g.ManagedBy, &g.Version, &g.CreatedAt, &g.UpdatedAt)
	return g, mapErr(err)
}

// CreateGroup inserts g.
func (q *Queries) CreateGroup(ctx context.Context, g *Group) error {
	if g.ID == "" {
		g.ID = NewID()
	}
	g.CreatedAt, g.UpdatedAt, g.Version = q.now(), q.now(), 1
	_, err := q.q.ExecContext(ctx, `INSERT INTO groups (`+groupCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		g.ID, g.RealmID, g.Slug, g.Name, g.Description, g.ParentID, g.ManagedBy, g.Version, g.CreatedAt, g.UpdatedAt)
	return mapErr(err)
}

// GetGroup loads a group by id.
func (q *Queries) GetGroup(ctx context.Context, realm, id string) (Group, error) {
	return scanGroup(q.q.QueryRowContext(ctx, `SELECT `+groupCols+` FROM groups WHERE realm_id=$1 AND id=$2`, realm, id))
}

// GetGroupBySlug loads a group by slug.
func (q *Queries) GetGroupBySlug(ctx context.Context, realm, slug string) (Group, error) {
	return scanGroup(q.q.QueryRowContext(ctx, `SELECT `+groupCols+` FROM groups WHERE realm_id=$1 AND slug=$2`, realm, slug))
}

// ListGroups returns all groups in a realm ordered by slug.
func (q *Queries) ListGroups(ctx context.Context, realm string) ([]Group, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+groupCols+` FROM groups WHERE realm_id=$1 ORDER BY slug`, realm)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanGroup)
}

// CountChildGroups counts groups whose parent is id.
func (q *Queries) CountChildGroups(ctx context.Context, realm, id string) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM groups WHERE realm_id=$1 AND parent_id=$2`, realm, id).Scan(&n)
	return n, mapErr(err)
}

// UpdateGroup writes mutable fields with an optimistic version check.
func (q *Queries) UpdateGroup(ctx context.Context, g *Group) error {
	now := q.now()
	res, err := q.q.ExecContext(ctx, `UPDATE groups SET slug=$1, name=$2, description=$3, parent_id=$4, managed_by=$5,
		version=version+1, updated_at=$6 WHERE realm_id=$7 AND id=$8 AND version=$9`,
		g.Slug, g.Name, g.Description, g.ParentID, g.ManagedBy, now, g.RealmID, g.ID, g.Version)
	if err := checkOne(res, err, true); err != nil {
		return q.staleOrMissing(ctx, "groups", g.RealmID, g.ID, err)
	}
	g.Version++
	g.UpdatedAt = now
	return nil
}

// DeleteGroup removes a group; memberships cascade, children are detached.
func (q *Queries) DeleteGroup(ctx context.Context, realm, id string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM groups WHERE realm_id=$1 AND id=$2`, realm, id)
	return checkOne(res, err, false)
}

// Membership is one user's place in a group.
type Membership struct {
	GroupID   string
	UserID    string
	AddedBy   string
	Source    string // manual | profile:<id> | gitops | invite
	ExpiresAt *time.Time
	CreatedAt time.Time
}

// AddMember adds (or refreshes) a membership.
func (q *Queries) AddMember(ctx context.Context, m Membership) error {
	if m.Source == "" {
		m.Source = "manual"
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO group_members (group_id, user_id, added_by, source, expires_at, created_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (group_id, user_id) DO UPDATE SET added_by=excluded.added_by, source=excluded.source, expires_at=excluded.expires_at`,
		m.GroupID, m.UserID, m.AddedBy, m.Source, utc(m.ExpiresAt), q.now())
	return mapErr(err)
}

// RemoveMember deletes a membership.
func (q *Queries) RemoveMember(ctx context.Context, groupID, userID string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM group_members WHERE group_id=$1 AND user_id=$2`, groupID, userID)
	return checkOne(res, err, false)
}

// ListMembers returns a group's direct members.
func (q *Queries) ListMembers(ctx context.Context, groupID string) ([]Membership, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT group_id, user_id, added_by, source, expires_at, created_at
		FROM group_members WHERE group_id=$1 ORDER BY created_at`, groupID)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, func(r interface{ Scan(...any) error }) (Membership, error) {
		var m Membership
		return m, mapErr(r.Scan(&m.GroupID, &m.UserID, &m.AddedBy, &m.Source, &m.ExpiresAt, &m.CreatedAt))
	})
}

// EffectiveGroupSlugs returns the slugs of the user's unexpired groups plus
// their parent groups (one level), sorted and de-duplicated.
func (q *Queries) EffectiveGroupSlugs(ctx context.Context, realm, userID string) ([]string, error) {
	rows, err := q.q.QueryContext(ctx, `
		SELECT g.slug FROM group_members m JOIN groups g ON g.id = m.group_id
		 WHERE g.realm_id=$1 AND m.user_id=$2 AND (m.expires_at IS NULL OR m.expires_at > $3)
		UNION
		SELECT p.slug FROM group_members m JOIN groups g ON g.id = m.group_id JOIN groups p ON p.id = g.parent_id
		 WHERE g.realm_id=$1 AND m.user_id=$2 AND (m.expires_at IS NULL OR m.expires_at > $3)
		ORDER BY 1`, realm, userID, q.now())
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, func(r interface{ Scan(...any) error }) (string, error) {
		var s string
		return s, mapErr(r.Scan(&s))
	})
}

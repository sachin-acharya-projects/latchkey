package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// User is a human principal. UsernameKey and EmailKey are normalized forms
// computed by the core layer; the store only enforces their uniqueness.
type User struct {
	ID             string
	RealmID        string
	Username       string
	UsernameKey    string
	Email          *string
	EmailKey       *string
	EmailVerified  bool
	DisplayName    string
	GivenName      string
	FamilyName     string
	Status         string // invited | active | disabled | locked
	Attributes     map[string]any
	LastLoginAt    *time.Time
	DisabledReason *string
	ManagedBy      *string
	AvatarAt       *time.Time // nil = no profile picture
	Version        int
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

const userCols = `id, realm_id, username, username_key, email, email_key, email_verified, display_name,
	given_name, family_name, status, attributes, last_login_at, disabled_reason, managed_by, version, created_at, updated_at, avatar_at`

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var attrs JSON[map[string]any]
	err := row.Scan(&u.ID, &u.RealmID, &u.Username, &u.UsernameKey, &u.Email, &u.EmailKey, &u.EmailVerified,
		&u.DisplayName, &u.GivenName, &u.FamilyName, &u.Status, &attrs, &u.LastLoginAt, &u.DisabledReason,
		&u.ManagedBy, &u.Version, &u.CreatedAt, &u.UpdatedAt, &u.AvatarAt)
	if attrs.V == nil {
		attrs.V = map[string]any{}
	}
	u.Attributes = attrs.V
	return u, mapErr(err)
}

// CreateUser inserts u, filling ID (if empty), timestamps and version.
func (q *Queries) CreateUser(ctx context.Context, u *User) error {
	if u.ID == "" {
		u.ID = NewID()
	}
	if u.Attributes == nil {
		u.Attributes = map[string]any{}
	}
	u.CreatedAt, u.UpdatedAt, u.Version = q.now(), q.now(), 1
	_, err := q.q.ExecContext(ctx, `INSERT INTO users (`+userCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,NULL)`,
		u.ID, u.RealmID, u.Username, u.UsernameKey, u.Email, u.EmailKey, u.EmailVerified, u.DisplayName,
		u.GivenName, u.FamilyName, u.Status, J(u.Attributes), utc(u.LastLoginAt), u.DisabledReason, u.ManagedBy,
		u.Version, u.CreatedAt, u.UpdatedAt)
	return mapErr(err)
}

// GetUser loads a user by id.
func (q *Queries) GetUser(ctx context.Context, realm, id string) (User, error) {
	return scanUser(q.q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE realm_id=$1 AND id=$2`, realm, id))
}

// GetUserByUsernameKey loads a user by normalized username.
func (q *Queries) GetUserByUsernameKey(ctx context.Context, realm, key string) (User, error) {
	return scanUser(q.q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE realm_id=$1 AND username_key=$2`, realm, key))
}

// UserFilter narrows ListUsers.
type UserFilter struct {
	Status string // optional
	Query  string // optional substring on username/display name/email (case-insensitive)
	After  string // cursor: last id of the previous page
	Limit  int    // default 50, max 500
}

// ListUsers returns users ordered by id (UUIDv7 ⇒ creation order).
func (q *Queries) ListUsers(ctx context.Context, realm string, f UserFilter) ([]User, error) {
	limit := clampLimit(f.Limit)
	like := "%" + escapeLike(lower(f.Query)) + "%"
	rows, err := q.q.QueryContext(ctx, `SELECT `+userCols+` FROM users
		WHERE realm_id=$1 AND ($2='' OR status=$2) AND id > $3
		  AND ($4='%%' OR LOWER(username) LIKE $4 ESCAPE '\' OR LOWER(display_name) LIKE $4 ESCAPE '\' OR LOWER(COALESCE(email,'')) LIKE $4 ESCAPE '\')
		ORDER BY id LIMIT $5`, realm, f.Status, f.After, like, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanUser)
}

// UpdateUser writes all mutable fields if u.Version matches, then bumps it.
func (q *Queries) UpdateUser(ctx context.Context, u *User) error {
	now := q.now()
	res, err := q.q.ExecContext(ctx, `UPDATE users SET username=$1, username_key=$2, email=$3, email_key=$4,
		email_verified=$5, display_name=$6, given_name=$7, family_name=$8, status=$9, attributes=$10,
		last_login_at=$11, disabled_reason=$12, managed_by=$13, version=version+1, updated_at=$14
		WHERE realm_id=$15 AND id=$16 AND version=$17`,
		u.Username, u.UsernameKey, u.Email, u.EmailKey, u.EmailVerified, u.DisplayName, u.GivenName,
		u.FamilyName, u.Status, J(u.Attributes), utc(u.LastLoginAt), u.DisabledReason, u.ManagedBy, now,
		u.RealmID, u.ID, u.Version)
	if err := checkOne(res, err, true); err != nil {
		return q.staleOrMissing(ctx, "users", u.RealmID, u.ID, err)
	}
	u.Version++
	u.UpdatedAt = now
	return nil
}

// DeleteUser removes a user (memberships cascade).
func (q *Queries) DeleteUser(ctx context.Context, realm, id string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM users WHERE realm_id=$1 AND id=$2`, realm, id)
	return checkOne(res, err, false)
}

// staleOrMissing distinguishes "row gone" from "version changed".
func (q *Queries) staleOrMissing(ctx context.Context, table, realm, id string, err error) error {
	if !errors.Is(err, ErrStale) {
		return err
	}
	var one int
	if e := q.q.QueryRowContext(ctx, `SELECT 1 FROM `+table+` WHERE realm_id=$1 AND id=$2`, realm, id).Scan(&one); errors.Is(e, sql.ErrNoRows) {
		return ErrNotFound
	}
	return ErrStale
}

// PutAvatar stores a user's (already normalized) profile picture.
func (q *Queries) PutAvatar(ctx context.Context, userID string, image []byte) error {
	now := q.now()
	if _, err := q.q.ExecContext(ctx, `INSERT INTO user_avatars (user_id, image, updated_at) VALUES ($1,$2,$3)
		ON CONFLICT (user_id) DO UPDATE SET image=excluded.image, updated_at=excluded.updated_at`, userID, image, now); err != nil {
		return mapErr(err)
	}
	res, err := q.q.ExecContext(ctx, `UPDATE users SET avatar_at=$1 WHERE id=$2`, now, userID)
	return checkOne(res, err, false)
}

// GetAvatar returns a user's picture and when it changed.
func (q *Queries) GetAvatar(ctx context.Context, userID string) ([]byte, time.Time, error) {
	var img []byte
	var at time.Time
	err := q.q.QueryRowContext(ctx, `SELECT image, updated_at FROM user_avatars WHERE user_id=$1`, userID).Scan(&img, &at)
	return img, at, mapErr(err)
}

// DeleteAvatar removes a user's picture.
func (q *Queries) DeleteAvatar(ctx context.Context, userID string) error {
	if _, err := q.q.ExecContext(ctx, `DELETE FROM user_avatars WHERE user_id=$1`, userID); err != nil {
		return mapErr(err)
	}
	_, err := q.q.ExecContext(ctx, `UPDATE users SET avatar_at=NULL WHERE id=$1`, userID)
	return mapErr(err)
}

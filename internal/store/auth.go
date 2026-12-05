package store

import (
	"context"
	"errors"
	"time"
)

// Credential is one authentication factor of a user.
type Credential struct {
	ID         string
	RealmID    string
	UserID     string
	Type       string // password | totp | webauthn | recovery | app_password
	Label      string
	Secret     []byte
	PublicData map[string]any
	AppID      *string
	Confirmed  bool // false while a TOTP/passkey enrollment is pending
	LastUsedAt *time.Time
	CreatedAt  time.Time
}

const credCols = `id, realm_id, user_id, type, label, secret, public_data, app_id, confirmed, last_used_at, created_at` //nolint:gosec // column names

func scanCred(row interface{ Scan(...any) error }) (Credential, error) {
	var c Credential
	var pd JSON[map[string]any]
	err := row.Scan(&c.ID, &c.RealmID, &c.UserID, &c.Type, &c.Label, &c.Secret, &pd, &c.AppID, &c.Confirmed, &c.LastUsedAt, &c.CreatedAt)
	c.PublicData = pd.V
	if c.PublicData == nil {
		c.PublicData = map[string]any{}
	}
	return c, mapErr(err)
}

// CreateCredential inserts a credential.
func (q *Queries) CreateCredential(ctx context.Context, c *Credential) error {
	if c.ID == "" {
		c.ID = NewID()
	}
	if c.PublicData == nil {
		c.PublicData = map[string]any{}
	}
	c.CreatedAt = q.now()
	_, err := q.q.ExecContext(ctx, `INSERT INTO credentials (`+credCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		c.ID, c.RealmID, c.UserID, c.Type, c.Label, c.Secret, J(c.PublicData), c.AppID, c.Confirmed, utc(c.LastUsedAt), c.CreatedAt)
	return mapErr(err)
}

// ListCredentials returns a user's credentials, optionally of one type.
func (q *Queries) ListCredentials(ctx context.Context, userID, typ string) ([]Credential, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+credCols+` FROM credentials WHERE user_id=$1 AND ($2='' OR type=$2) ORDER BY created_at`, userID, typ)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanCred)
}

// UpdateCredential writes secret, public data, confirmation and last use.
func (q *Queries) UpdateCredential(ctx context.Context, c *Credential) error {
	res, err := q.q.ExecContext(ctx, `UPDATE credentials SET label=$1, secret=$2, public_data=$3, confirmed=$4, last_used_at=$5 WHERE id=$6`,
		c.Label, c.Secret, J(c.PublicData), c.Confirmed, utc(c.LastUsedAt), c.ID)
	return checkOne(res, err, false)
}

// DeleteCredential removes one credential of a user.
func (q *Queries) DeleteCredential(ctx context.Context, userID, id string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM credentials WHERE user_id=$1 AND id=$2`, userID, id)
	return checkOne(res, err, false)
}

// DeleteCredentialsOfType removes all credentials of a type for a user.
func (q *Queries) DeleteCredentialsOfType(ctx context.Context, userID, typ string) error {
	_, err := q.q.ExecContext(ctx, `DELETE FROM credentials WHERE user_id=$1 AND type=$2`, userID, typ)
	return mapErr(err)
}

// Session is a browser session.
type Session struct {
	ID            string
	RealmID       string
	UserID        string
	TokenHash     []byte
	AuthTime      time.Time
	AMR           []string
	ACR           string
	IP            string
	UserAgent     string
	CreatedAt     time.Time
	LastSeenAt    time.Time
	ExpiresAt     time.Time
	IdleExpiresAt time.Time
	RevokedAt     *time.Time
}

const sessCols = `id, realm_id, user_id, token_hash, auth_time, amr, acr, ip, user_agent, created_at, last_seen_at, expires_at, idle_expires_at, revoked_at`

func scanSession(row interface{ Scan(...any) error }) (Session, error) {
	var s Session
	var amr JSON[[]string]
	err := row.Scan(&s.ID, &s.RealmID, &s.UserID, &s.TokenHash, &s.AuthTime, &amr, &s.ACR, &s.IP, &s.UserAgent,
		&s.CreatedAt, &s.LastSeenAt, &s.ExpiresAt, &s.IdleExpiresAt, &s.RevokedAt)
	s.AMR = amr.V
	return s, mapErr(err)
}

// CreateSession inserts a session.
func (q *Queries) CreateSession(ctx context.Context, s *Session) error {
	if s.ID == "" {
		s.ID = NewID()
	}
	now := q.now()
	s.CreatedAt, s.LastSeenAt = now, now
	_, err := q.q.ExecContext(ctx, `INSERT INTO sessions (`+sessCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		s.ID, s.RealmID, s.UserID, s.TokenHash, s.AuthTime.UTC().Truncate(time.Microsecond), J(s.AMR), s.ACR, s.IP, s.UserAgent,
		s.CreatedAt, s.LastSeenAt, s.ExpiresAt.UTC().Truncate(time.Microsecond), s.IdleExpiresAt.UTC().Truncate(time.Microsecond), utc(s.RevokedAt))
	return mapErr(err)
}

// GetSessionByToken loads a session by token hash (any state).
func (q *Queries) GetSessionByToken(ctx context.Context, hash []byte) (Session, error) {
	return scanSession(q.q.QueryRowContext(ctx, `SELECT `+sessCols+` FROM sessions WHERE token_hash=$1`, hash))
}

// ListSessions lists a user's unrevoked, unexpired sessions.
func (q *Queries) ListSessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+sessCols+` FROM sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at > $2
		ORDER BY last_seen_at DESC`, userID, q.now())
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanSession)
}

// TouchSession extends idle expiry (at most once a minute per session).
func (q *Queries) TouchSession(ctx context.Context, id string, idleExpires time.Time) error {
	now := q.now()
	_, err := q.q.ExecContext(ctx, `UPDATE sessions SET last_seen_at=$1, idle_expires_at=$2 WHERE id=$3 AND last_seen_at < $4`,
		now, idleExpires.UTC().Truncate(time.Microsecond), id, now.Add(-time.Minute))
	return mapErr(err)
}

// UpdateSessionAuth records a step-up (new auth time, methods, level).
func (q *Queries) UpdateSessionAuth(ctx context.Context, id string, authTime time.Time, amr []string, acr string) error {
	res, err := q.q.ExecContext(ctx, `UPDATE sessions SET auth_time=$1, amr=$2, acr=$3 WHERE id=$4`,
		authTime.UTC().Truncate(time.Microsecond), J(amr), acr, id)
	return checkOne(res, err, false)
}

// RevokeSession revokes one session of a user.
func (q *Queries) RevokeSession(ctx context.Context, userID, id string) error {
	res, err := q.q.ExecContext(ctx, `UPDATE sessions SET revoked_at=$1 WHERE user_id=$2 AND id=$3 AND revoked_at IS NULL`, q.now(), userID, id)
	return checkOne(res, err, false)
}

// RevokeUserSessions revokes all of a user's sessions except keepID.
func (q *Queries) RevokeUserSessions(ctx context.Context, userID, keepID string) (int64, error) {
	res, err := q.q.ExecContext(ctx, `UPDATE sessions SET revoked_at=$1 WHERE user_id=$2 AND id<>$3 AND revoked_at IS NULL
		AND expires_at > $1 AND idle_expires_at > $1`, q.now(), userID, keepID)
	if err != nil {
		return 0, mapErr(err)
	}
	return res.RowsAffected()
}

// PurgeSessions deletes sessions that expired or were revoked before cutoff.
func (q *Queries) PurgeSessions(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := q.q.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < $1 OR idle_expires_at < $1 OR revoked_at < $1`, cutoff.UTC())
	if err != nil {
		return 0, mapErr(err)
	}
	return res.RowsAffected()
}

// Throttle is a login throttling counter.
type Throttle struct {
	Key           string
	Failures      int
	NextAllowedAt time.Time
}

// GetThrottles loads counters for keys (missing keys are omitted).
func (q *Queries) GetThrottles(ctx context.Context, keys ...string) (map[string]Throttle, error) {
	out := map[string]Throttle{}
	for _, k := range keys {
		var t Throttle
		err := q.q.QueryRowContext(ctx, `SELECT key, failures, next_allowed_at FROM auth_throttle WHERE key=$1`, k).Scan(&t.Key, &t.Failures, &t.NextAllowedAt)
		if err == nil {
			out[k] = t
		} else if !errors.Is(mapErr(err), ErrNotFound) {
			return nil, mapErr(err)
		}
	}
	return out, nil
}

// PutThrottle writes a counter.
func (q *Queries) PutThrottle(ctx context.Context, t Throttle) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO auth_throttle (key, failures, next_allowed_at, updated_at) VALUES ($1,$2,$3,$4)
		ON CONFLICT (key) DO UPDATE SET failures=excluded.failures, next_allowed_at=excluded.next_allowed_at, updated_at=excluded.updated_at`,
		t.Key, t.Failures, t.NextAllowedAt.UTC().Truncate(time.Microsecond), q.now())
	return mapErr(err)
}

// ClearThrottle removes a counter (after a successful login).
func (q *Queries) ClearThrottle(ctx context.Context, key string) error {
	_, err := q.q.ExecContext(ctx, `DELETE FROM auth_throttle WHERE key=$1`, key)
	return mapErr(err)
}

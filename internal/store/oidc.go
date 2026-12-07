package store

import (
	"context"
	"time"
)

// OIDCClient is an app's OAuth2/OIDC client registration.
type OIDCClient struct {
	AppID        string
	AppSlug      string // filled on reads
	RealmID      string
	ClientID     string
	SecretHash   []byte
	Public       bool
	RedirectURIs []string
	LogoutURIs   []string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

const oidcClientSelect = `SELECT c.app_id, a.slug, c.realm_id, c.client_id, c.secret_hash, c.public, c.redirect_uris, c.logout_uris, c.created_at, c.updated_at
	FROM oidc_clients c JOIN apps a ON a.id = c.app_id`

func scanOIDCClient(row interface{ Scan(...any) error }) (OIDCClient, error) {
	var c OIDCClient
	var ru, lu JSON[[]string]
	err := row.Scan(&c.AppID, &c.AppSlug, &c.RealmID, &c.ClientID, &c.SecretHash, &c.Public, &ru, &lu, &c.CreatedAt, &c.UpdatedAt)
	c.RedirectURIs, c.LogoutURIs = ru.V, lu.V
	return c, mapErr(err)
}

// UpsertOIDCClient creates or replaces an app's client.
func (q *Queries) UpsertOIDCClient(ctx context.Context, c *OIDCClient) error {
	now := q.now()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	nz := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO oidc_clients (app_id, realm_id, client_id, secret_hash, public, redirect_uris, logout_uris, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (app_id) DO UPDATE SET secret_hash=excluded.secret_hash, public=excluded.public, redirect_uris=excluded.redirect_uris,
		  logout_uris=excluded.logout_uris, updated_at=excluded.updated_at`,
		c.AppID, c.RealmID, c.ClientID, c.SecretHash, c.Public, J(nz(c.RedirectURIs)), J(nz(c.LogoutURIs)), c.CreatedAt, c.UpdatedAt)
	return mapErr(err)
}

// GetOIDCClientByApp loads an app's client.
func (q *Queries) GetOIDCClientByApp(ctx context.Context, appID string) (OIDCClient, error) {
	return scanOIDCClient(q.q.QueryRowContext(ctx, oidcClientSelect+` WHERE c.app_id=$1`, appID))
}

// GetOIDCClient loads a client by client_id.
func (q *Queries) GetOIDCClient(ctx context.Context, clientID string) (OIDCClient, error) {
	return scanOIDCClient(q.q.QueryRowContext(ctx, oidcClientSelect+` WHERE c.client_id=$1`, clientID))
}

// DeleteOIDCClient removes an app's client and revokes its tokens.
func (q *Queries) DeleteOIDCClient(ctx context.Context, appID string) error {
	c, err := q.GetOIDCClientByApp(ctx, appID)
	if err != nil {
		return err
	}
	if _, err := q.q.ExecContext(ctx, `UPDATE oidc_tokens SET revoked_at=$1 WHERE client_id=$2 AND revoked_at IS NULL`, q.now(), c.ClientID); err != nil {
		return mapErr(err)
	}
	res, err := q.q.ExecContext(ctx, `DELETE FROM oidc_clients WHERE app_id=$1`, appID)
	return checkOne(res, err, false)
}

// OIDCAuthRequest is a pending authorization request.
type OIDCAuthRequest struct {
	ID        string
	RealmID   string
	ClientID  string
	Data      map[string]any
	UserID    *string
	AuthTime  *time.Time
	AMR       []string
	Done      bool
	ExpiresAt time.Time
}

func scanAuthReq(row interface{ Scan(...any) error }) (OIDCAuthRequest, error) {
	var a OIDCAuthRequest
	var d JSON[map[string]any]
	var amr JSON[[]string]
	err := row.Scan(&a.ID, &a.RealmID, &a.ClientID, &d, &a.UserID, &a.AuthTime, &amr, &a.Done, &a.ExpiresAt)
	a.Data, a.AMR = d.V, amr.V
	return a, mapErr(err)
}

const authReqCols = `id, realm_id, client_id, data, user_id, auth_time, amr, done, expires_at`

// CreateOIDCAuthRequest stores a new request.
func (q *Queries) CreateOIDCAuthRequest(ctx context.Context, a *OIDCAuthRequest) error {
	if a.AMR == nil {
		a.AMR = []string{}
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO oidc_auth_requests (id, realm_id, client_id, data, user_id, auth_time, amr, done, expires_at, created_at)
		VALUES ($1,$2,$3,$4,NULL,NULL,$5,FALSE,$6,$7)`, a.ID, a.RealmID, a.ClientID, J(a.Data), J(a.AMR), a.ExpiresAt.UTC().Truncate(time.Microsecond), q.now())
	return mapErr(err)
}

// GetOIDCAuthRequest loads an unexpired request by id.
func (q *Queries) GetOIDCAuthRequest(ctx context.Context, id string) (OIDCAuthRequest, error) {
	return scanAuthReq(q.q.QueryRowContext(ctx, `SELECT `+authReqCols+` FROM oidc_auth_requests WHERE id=$1 AND expires_at > $2`, id, q.now()))
}

// GetOIDCAuthRequestByCode loads a request by its code hash.
func (q *Queries) GetOIDCAuthRequestByCode(ctx context.Context, codeHash []byte) (OIDCAuthRequest, error) {
	return scanAuthReq(q.q.QueryRowContext(ctx, `SELECT `+authReqCols+` FROM oidc_auth_requests WHERE code_hash=$1 AND expires_at > $2`, codeHash, q.now()))
}

// CompleteOIDCAuthRequest records who signed in.
func (q *Queries) CompleteOIDCAuthRequest(ctx context.Context, id, userID string, authTime time.Time, amr []string) error {
	res, err := q.q.ExecContext(ctx, `UPDATE oidc_auth_requests SET user_id=$1, auth_time=$2, amr=$3, done=TRUE WHERE id=$4 AND expires_at > $5`,
		userID, authTime.UTC().Truncate(time.Microsecond), J(amr), id, q.now())
	return checkOne(res, err, false)
}

// SetOIDCAuthCode attaches a (hashed) code; codes live one minute.
func (q *Queries) SetOIDCAuthCode(ctx context.Context, id string, codeHash []byte) error {
	res, err := q.q.ExecContext(ctx, `UPDATE oidc_auth_requests SET code_hash=$1, expires_at=$2 WHERE id=$3`, codeHash, q.now().Add(time.Minute), id)
	return checkOne(res, err, false)
}

// DeleteOIDCAuthRequest removes a request (codes are single-use).
func (q *Queries) DeleteOIDCAuthRequest(ctx context.Context, id string) error {
	_, err := q.q.ExecContext(ctx, `DELETE FROM oidc_auth_requests WHERE id=$1`, id)
	return mapErr(err)
}

// OIDCToken is an issued access or refresh token.
type OIDCToken struct {
	ID        string
	RealmID   string
	Kind      string
	TokenHash []byte
	FamilyID  string
	ClientID  string
	UserID    string
	Scopes    []string
	Audience  []string
	AMR       []string
	AuthTime  time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
	RevokedAt *time.Time
}

const tokCols = `id, realm_id, kind, token_hash, family_id, client_id, user_id, scopes, audience, amr, auth_time, expires_at, used_at, revoked_at`

func scanTok(row interface{ Scan(...any) error }) (OIDCToken, error) {
	var t OIDCToken
	var sc, au, amr JSON[[]string]
	err := row.Scan(&t.ID, &t.RealmID, &t.Kind, &t.TokenHash, &t.FamilyID, &t.ClientID, &t.UserID, &sc, &au, &amr, &t.AuthTime, &t.ExpiresAt, &t.UsedAt, &t.RevokedAt)
	t.Scopes, t.Audience, t.AMR = sc.V, au.V, amr.V
	return t, mapErr(err)
}

// CreateOIDCToken stores a token.
func (q *Queries) CreateOIDCToken(ctx context.Context, t *OIDCToken) error {
	if t.ID == "" {
		t.ID = NewID()
	}
	nz := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO oidc_tokens (`+tokCols+`, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NULL,NULL,$13)`,
		t.ID, t.RealmID, t.Kind, t.TokenHash, t.FamilyID, t.ClientID, t.UserID, J(nz(t.Scopes)), J(nz(t.Audience)), J(nz(t.AMR)),
		t.AuthTime.UTC().Truncate(time.Microsecond), t.ExpiresAt.UTC().Truncate(time.Microsecond), q.now())
	return mapErr(err)
}

// GetOIDCToken loads a token by id.
func (q *Queries) GetOIDCToken(ctx context.Context, id string) (OIDCToken, error) {
	return scanTok(q.q.QueryRowContext(ctx, `SELECT `+tokCols+` FROM oidc_tokens WHERE id=$1`, id))
}

// GetOIDCTokenByHash loads a refresh token by hash.
func (q *Queries) GetOIDCTokenByHash(ctx context.Context, h []byte) (OIDCToken, error) {
	return scanTok(q.q.QueryRowContext(ctx, `SELECT `+tokCols+` FROM oidc_tokens WHERE token_hash=$1`, h))
}

// MarkOIDCTokenUsed records a refresh token's rotation; it fails with
// ErrNotFound if the token was already used (a concurrent or replayed use).
func (q *Queries) MarkOIDCTokenUsed(ctx context.Context, id string) error {
	res, err := q.q.ExecContext(ctx, `UPDATE oidc_tokens SET used_at=$1 WHERE id=$2 AND used_at IS NULL AND revoked_at IS NULL`, q.now(), id)
	return checkOne(res, err, false)
}

// RevokeOIDCToken revokes one token.
func (q *Queries) RevokeOIDCToken(ctx context.Context, id string) error {
	_, err := q.q.ExecContext(ctx, `UPDATE oidc_tokens SET revoked_at=$1 WHERE id=$2 AND revoked_at IS NULL`, q.now(), id)
	return mapErr(err)
}

// RevokeOIDCFamily revokes every token of a refresh chain.
func (q *Queries) RevokeOIDCFamily(ctx context.Context, family string) error {
	_, err := q.q.ExecContext(ctx, `UPDATE oidc_tokens SET revoked_at=$1 WHERE family_id=$2 AND revoked_at IS NULL`, q.now(), family)
	return mapErr(err)
}

// RevokeOIDCUserTokens revokes a user's tokens (for one client, or all with "").
func (q *Queries) RevokeOIDCUserTokens(ctx context.Context, userID, clientID string) error {
	_, err := q.q.ExecContext(ctx, `UPDATE oidc_tokens SET revoked_at=$1 WHERE user_id=$2 AND ($3='' OR client_id=$3) AND revoked_at IS NULL`, q.now(), userID, clientID)
	return mapErr(err)
}

// PurgeOIDC deletes expired requests and tokens expired before cutoff.
func (q *Queries) PurgeOIDC(ctx context.Context, cutoff time.Time) error {
	if _, err := q.q.ExecContext(ctx, `DELETE FROM oidc_auth_requests WHERE expires_at < $1`, q.now()); err != nil {
		return mapErr(err)
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM oidc_tokens WHERE expires_at < $1`, cutoff.UTC())
	return mapErr(err)
}

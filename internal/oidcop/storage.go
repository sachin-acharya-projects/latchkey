package oidcop

import (
	"context"
	"errors"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Token lifetimes.
const (
	authRequestTTL = 10 * time.Minute
	accessTTL      = 15 * time.Minute
	refreshTTL     = 30 * 24 * time.Hour
)

// storage implements op.Storage on top of Latchkey's store and core.
type storage struct {
	st       *store.Store
	svc      *core.Service
	dec      *core.Decider
	keys     *core.Keys
	realm    string
	loginURL string
}

var _ op.Storage = (*storage)(nil)

// ---------------------------------------------------------------- auth requests

func (s *storage) CreateAuthRequest(ctx context.Context, r *oidc.AuthRequest, _ string) (op.AuthRequest, error) {
	row := store.OIDCAuthRequest{ID: store.NewID(), RealmID: s.realm, ClientID: r.ClientID, ExpiresAt: time.Now().Add(authRequestTTL),
		Data: map[string]any{"request": r, "created": time.Now().UTC().Format(time.RFC3339Nano)}}
	// Round-trip through JSON so what we return equals what we will load.
	if err := s.st.Q().CreateOIDCAuthRequest(ctx, &row); err != nil {
		return nil, err
	}
	stored, err := s.st.Q().GetOIDCAuthRequest(ctx, row.ID)
	if err != nil {
		return nil, err
	}
	return newAuthRequest(stored)
}

func (s *storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	row, err := s.st.Q().GetOIDCAuthRequest(ctx, id)
	if err != nil {
		return nil, oidc.ErrInvalidRequest().WithDescription("sign-in request expired or unknown; start again")
	}
	return newAuthRequest(row)
}

func (s *storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	row, err := s.st.Q().GetOIDCAuthRequestByCode(ctx, lkcrypto.HashToken(code))
	if err != nil {
		return nil, oidc.ErrInvalidGrant().WithDescription("code is invalid, expired or already used")
	}
	return newAuthRequest(row)
}

func (s *storage) SaveAuthCode(ctx context.Context, id, code string) error {
	return s.st.Q().SetOIDCAuthCode(ctx, id, lkcrypto.HashToken(code))
}

func (s *storage) DeleteAuthRequest(ctx context.Context, id string) error {
	return s.st.Q().DeleteOIDCAuthRequest(ctx, id)
}

// ---------------------------------------------------------------- tokens

// grantOf extracts who/what a token request is about.
func grantOf(req op.TokenRequest) (clientID string, amr []string, authTime time.Time) {
	if a, ok := req.(interface{ GetClientID() string }); ok {
		clientID = a.GetClientID()
	}
	if a, ok := req.(interface{ GetAMR() []string }); ok {
		amr = a.GetAMR()
	}
	if a, ok := req.(interface{ GetAuthTime() time.Time }); ok {
		authTime = a.GetAuthTime()
	}
	if authTime.IsZero() {
		authTime = time.Now()
	}
	return clientID, amr, authTime
}

func (s *storage) newAccess(ctx context.Context, q *store.Queries, req op.TokenRequest, family string) (store.OIDCToken, error) {
	clientID, amr, authTime := grantOf(req)
	t := store.OIDCToken{RealmID: s.realm, Kind: "access", FamilyID: family, ClientID: clientID, UserID: req.GetSubject(),
		Scopes: req.GetScopes(), Audience: req.GetAudience(), AMR: amr, AuthTime: authTime, ExpiresAt: time.Now().Add(accessTTL)}
	if t.FamilyID == "" {
		t.FamilyID = store.NewID()
	}
	return t, q.CreateOIDCToken(ctx, &t)
}

func (s *storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	t, err := s.newAccess(ctx, s.st.Q(), req, "")
	return t.ID, t.ExpiresAt, err
}

func (s *storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, current string) (string, string, time.Time, error) {
	var access store.OIDCToken
	refresh := lkcrypto.Token("lkr_", 32)
	err := s.st.Tx(ctx, func(q *store.Queries) error {
		family := ""
		if current != "" {
			old, err := q.GetOIDCTokenByHash(ctx, lkcrypto.HashToken(current))
			if err != nil {
				return oidc.ErrInvalidGrant()
			}
			// Single use: a second use of the same refresh token fails here.
			if err := q.MarkOIDCTokenUsed(ctx, old.ID); err != nil {
				return oidc.ErrInvalidGrant().WithDescription("refresh token already used")
			}
			family = old.FamilyID
		}
		var err error
		if access, err = s.newAccess(ctx, q, req, family); err != nil {
			return err
		}
		clientID, amr, authTime := grantOf(req)
		rt := store.OIDCToken{RealmID: s.realm, Kind: "refresh", TokenHash: lkcrypto.HashToken(refresh), FamilyID: access.FamilyID,
			ClientID: clientID, UserID: req.GetSubject(), Scopes: req.GetScopes(), Audience: req.GetAudience(), AMR: amr,
			AuthTime: authTime, ExpiresAt: time.Now().Add(refreshTTL)}
		return q.CreateOIDCToken(ctx, &rt)
	})
	if err != nil {
		return "", "", time.Time{}, err
	}
	return access.ID, refresh, access.ExpiresAt, nil
}

// TokenRequestByRefreshToken validates a refresh token. Reusing a token
// that was already rotated means it leaked: the whole chain is revoked.
// Access is re-checked, so revoking a grant or disabling a user ends refresh.
func (s *storage) TokenRequestByRefreshToken(ctx context.Context, token string) (op.RefreshTokenRequest, error) {
	q := s.st.Q()
	t, err := q.GetOIDCTokenByHash(ctx, lkcrypto.HashToken(token))
	if err != nil || t.Kind != "refresh" || t.RealmID != s.realm {
		return nil, oidc.ErrInvalidGrant()
	}
	if t.UsedAt != nil {
		_ = q.RevokeOIDCFamily(ctx, t.FamilyID)
		s.audit(ctx, t.UserID, "security.refresh_token_reuse", map[string]any{"client_id": t.ClientID})
		return nil, oidc.ErrInvalidGrant().WithDescription("refresh token reuse detected; signed out")
	}
	if t.RevokedAt != nil || time.Now().After(t.ExpiresAt) {
		return nil, oidc.ErrInvalidGrant()
	}
	if err := s.checkAccess(ctx, t.UserID, t.ClientID, authz.Context{Authenticated: true, AMR: t.AMR, ACR: core.ACR(t.AMR), AuthTime: t.AuthTime, Protocol: "oidc"}); err != nil {
		_ = q.RevokeOIDCFamily(ctx, t.FamilyID)
		return nil, oidc.ErrInvalidGrant().WithDescription("access was revoked")
	}
	return &tokenGrant{tok: t}, nil
}

// checkAccess verifies the user may still use the client's app.
func (s *storage) checkAccess(ctx context.Context, userID, clientID string, c authz.Context) error {
	cl, err := s.svc.OIDCClientByID(ctx, clientID)
	if err != nil {
		return err
	}
	d, err := s.dec.DecideUser(ctx, userID, cl.AppSlug+":access", "lk:"+cl.AppSlug, c)
	if err != nil {
		return err
	}
	if !d.Allowed && !d.StepUp() {
		return errors.New("access denied: " + d.Reason)
	}
	return nil
}

func (s *storage) TerminateSession(ctx context.Context, userID, clientID string) error {
	return s.st.Q().RevokeOIDCUserTokens(ctx, userID, clientID)
}

func (s *storage) lookupToken(ctx context.Context, tokenOrID string) (store.OIDCToken, error) {
	q := s.st.Q()
	if t, err := q.GetOIDCTokenByHash(ctx, lkcrypto.HashToken(tokenOrID)); err == nil {
		return t, nil
	}
	return q.GetOIDCToken(ctx, tokenOrID)
}

func (s *storage) RevokeToken(ctx context.Context, tokenOrID, _ string, clientID string) *oidc.Error {
	t, err := s.lookupToken(ctx, tokenOrID)
	if err != nil {
		return nil // RFC 7009: unknown tokens are not an error
	}
	if t.ClientID != clientID {
		return oidc.ErrInvalidClient().WithDescription("token was issued to another client")
	}
	if t.Kind == "refresh" {
		_ = s.st.Q().RevokeOIDCFamily(ctx, t.FamilyID)
	} else {
		_ = s.st.Q().RevokeOIDCToken(ctx, t.ID)
	}
	return nil
}

func (s *storage) GetRefreshTokenInfo(ctx context.Context, clientID, token string) (string, string, error) {
	t, err := s.st.Q().GetOIDCTokenByHash(ctx, lkcrypto.HashToken(token))
	if err != nil || t.Kind != "refresh" || t.ClientID != clientID {
		return "", "", op.ErrInvalidRefreshToken
	}
	return t.UserID, t.ID, nil
}

// ---------------------------------------------------------------- keys

type signingKey struct{ k *lkcrypto.SigningKey }

func (k signingKey) SignatureAlgorithm() jose.SignatureAlgorithm {
	return jose.SignatureAlgorithm(k.k.Alg)
}
func (k signingKey) Key() any   { return k.k.Private }
func (k signingKey) ID() string { return k.k.KID }

type publicKey struct{ k *lkcrypto.SigningKey }

func (k publicKey) ID() string                         { return k.k.KID }
func (k publicKey) Algorithm() jose.SignatureAlgorithm { return jose.SignatureAlgorithm(k.k.Alg) }
func (k publicKey) Use() string                        { return "sig" }
func (k publicKey) Key() any                           { return k.k.Private.Public() }

func (s *storage) SigningKey(context.Context) (op.SigningKey, error) {
	k := s.keys.Active()
	if k == nil {
		return nil, errors.New("no active signing key")
	}
	return signingKey{k}, nil
}

func (s *storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	var out []jose.SignatureAlgorithm
	for _, k := range s.keys.All() {
		a := jose.SignatureAlgorithm(k.Alg)
		if !containsAlg(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

func containsAlg(as []jose.SignatureAlgorithm, a jose.SignatureAlgorithm) bool {
	for _, x := range as {
		if x == a {
			return true
		}
	}
	return false
}

func (s *storage) KeySet(context.Context) ([]op.Key, error) {
	var out []op.Key
	for _, k := range s.keys.All() {
		out = append(out, publicKey{k})
	}
	return out, nil
}

// ---------------------------------------------------------------- clients

func (s *storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	c, err := s.svc.OIDCClientByID(ctx, clientID)
	if err != nil {
		return nil, oidc.ErrInvalidClient().WithDescription("unknown client_id")
	}
	return &client{c: c, loginURL: s.loginURL}, nil
}

func (s *storage) AuthorizeClientIDSecret(ctx context.Context, clientID, secret string) error {
	c, err := s.svc.OIDCClientByID(ctx, clientID)
	if err != nil || !core.CheckOIDCSecret(c, secret) {
		return oidc.ErrInvalidClient().WithDescription("client authentication failed")
	}
	return nil
}

// ---------------------------------------------------------------- claims

// fillUserinfo sets standard claims for the granted scopes. Per-app
// usernames (AppIdentity) arrive in P2; until then the global username is
// sent as preferred_username.
func (s *storage) fillUserinfo(ctx context.Context, ui *oidc.UserInfo, userID, clientID string, scopes []string) error {
	u, err := s.svc.GetUser(ctx, userID)
	if err != nil || u.Status != "active" {
		return errors.New("user not found or not active")
	}
	ui.Subject = u.ID
	for _, sc := range scopes {
		switch sc {
		case oidc.ScopeProfile:
			ui.Name, ui.GivenName, ui.FamilyName = u.DisplayName, u.GivenName, u.FamilyName
			ui.PreferredUsername, ui.Nickname = u.Username, u.Username
			ui.UpdatedAt = oidc.FromTime(u.UpdatedAt)
		case oidc.ScopeEmail:
			if u.Email != nil {
				ui.Email, ui.EmailVerified = *u.Email, oidc.Bool(u.EmailVerified)
			}
		case scopeGroups:
			roles, err := s.roles(ctx, userID, clientID)
			if err != nil {
				return err
			}
			ui.AppendClaims("groups", roles)
		}
	}
	return nil
}

// roles returns the app roles of the user (values for the "groups" claim).
func (s *storage) roles(ctx context.Context, userID, clientID string) ([]string, error) {
	c, err := s.svc.OIDCClientByID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	roles, err := s.dec.RolesFor(ctx, "user:"+userID, c.AppSlug, authz.Context{Authenticated: true, Protocol: "oidc", AuthTime: time.Now(), AMR: []string{"pwd"}})
	if roles == nil {
		roles = []string{}
	}
	return roles, err
}

func (s *storage) SetUserinfoFromScopes(ctx context.Context, ui *oidc.UserInfo, userID, clientID string, scopes []string) error {
	return s.fillUserinfo(ctx, ui, userID, clientID, scopes)
}

func (s *storage) SetUserinfoFromRequest(ctx context.Context, ui *oidc.UserInfo, req op.IDTokenRequest, scopes []string) error {
	return s.fillUserinfo(ctx, ui, req.GetSubject(), req.GetClientID(), scopes)
}

func (s *storage) activeToken(ctx context.Context, tokenID string) (store.OIDCToken, error) {
	t, err := s.st.Q().GetOIDCToken(ctx, tokenID)
	if err != nil || t.Kind != "access" || t.RevokedAt != nil || time.Now().After(t.ExpiresAt) {
		return store.OIDCToken{}, errors.New("token is invalid or expired")
	}
	return t, nil
}

func (s *storage) SetUserinfoFromToken(ctx context.Context, ui *oidc.UserInfo, tokenID, _, _ string) error {
	t, err := s.activeToken(ctx, tokenID)
	if err != nil {
		return err
	}
	return s.fillUserinfo(ctx, ui, t.UserID, t.ClientID, t.Scopes)
}

func (s *storage) SetIntrospectionFromToken(ctx context.Context, resp *oidc.IntrospectionResponse, tokenID, _, clientID string) error {
	t, err := s.activeToken(ctx, tokenID)
	if err != nil {
		return err
	}
	if t.ClientID != clientID && !containsStr(t.Audience, clientID) {
		return errors.New("token belongs to another client")
	}
	var ui oidc.UserInfo
	if err := s.fillUserinfo(ctx, &ui, t.UserID, t.ClientID, t.Scopes); err != nil {
		return err
	}
	resp.SetUserInfo(&ui)
	resp.Active, resp.Scope, resp.ClientID, resp.Subject = true, t.Scopes, t.ClientID, t.UserID
	resp.Expiration, resp.AuthTime, resp.Audience = oidc.FromTime(t.ExpiresAt), oidc.FromTime(t.AuthTime), t.Audience
	return nil
}

func containsStr(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func (s *storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	if !containsStr(scopes, scopeGroups) {
		return nil, nil
	}
	roles, err := s.roles(ctx, userID, clientID)
	return map[string]any{"groups": roles}, err
}

func (s *storage) GetPrivateClaimsFromRequest(ctx context.Context, req op.TokenRequest, scopes []string) (map[string]any, error) {
	clientID, _, _ := grantOf(req)
	return s.GetPrivateClaimsFromScopes(ctx, req.GetSubject(), clientID, scopes)
}

func (s *storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errors.New("JWT profile grants are not supported")
}

func (s *storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, errors.New("JWT profile grants are not supported")
}

func (s *storage) Health(ctx context.Context) error {
	_, err := s.st.Q().LatestAuditSeq(ctx)
	return err
}

func (s *storage) audit(ctx context.Context, userID, action string, data map[string]any) {
	_ = s.st.Tx(ctx, func(q *store.Queries) error {
		return q.AppendAudit(ctx, &store.AuditEvent{RealmID: s.realm, Actor: "system", Action: action, TargetType: "user", TargetID: userID, Data: data})
	})
}

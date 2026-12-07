package core

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/url"
	"strings"

	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// OIDCClient is an app's OIDC/OAuth2 client registration.
type OIDCClient = store.OIDCClient

// OIDCClientInput configures an app's client.
type OIDCClientInput struct {
	RedirectURIs []string `json:"redirect_uris"`
	LogoutURIs   []string `json:"post_logout_redirect_uris"`
	// Public clients (SPAs, mobile and CLI apps) have no secret and must use PKCE.
	Public bool `json:"public"`
}

func hashClientSecret(s string) []byte {
	h := sha256.Sum256([]byte("latchkey client secret v1\x00" + s))
	return h[:]
}

func checkRedirect(c *checker, field, raw string) {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Scheme == "" || (u.Host == "" && (u.Scheme == "http" || u.Scheme == "https")):
		c.add(field, "%q must be an absolute URL like https://app.example.com/callback", raw)
	case u.Fragment != "" || strings.Contains(raw, "#"):
		c.add(field, "%q must not contain a #fragment", raw)
	case strings.Contains(raw, "*"):
		c.add(field, "%q: wildcards are not allowed; list each redirect URL exactly", raw)
	}
}

// SetOIDCClient creates or updates an app's client. On creation (or when
// a confidential client has no secret yet) it returns the new secret, shown
// once; otherwise secret is "".
func (s *Service) SetOIDCClient(ctx context.Context, a Actor, appSlug string, in OIDCClientInput) (client OIDCClient, secret string, err error) {
	var c checker
	if len(in.RedirectURIs) == 0 {
		c.add("redirect_uris", "at least one redirect URL is required (where the app receives the sign-in result)")
	}
	for i, u := range in.RedirectURIs {
		checkRedirect(&c, "redirect_uris["+itoa(i)+"]", u)
	}
	for i, u := range in.LogoutURIs {
		checkRedirect(&c, "post_logout_redirect_uris["+itoa(i)+"]", u)
	}
	if err := c.err(); err != nil {
		return OIDCClient{}, "", err
	}
	err = s.do(ctx, a, change{action: "app.oidc_client_set", targetType: "app", targetID: func() string { return client.AppID },
		data: func() map[string]any {
			return map[string]any{"client_id": client.ClientID, "redirect_uris": in.RedirectURIs, "public": in.Public}
		}},
		func(q *store.Queries) error {
			app, err := q.GetAppBySlug(ctx, s.realm, appSlug)
			if err != nil {
				return err
			}
			existing, err := q.GetOIDCClientByApp(ctx, app.ID)
			switch {
			case errors.Is(err, store.ErrNotFound):
				client = OIDCClient{AppID: app.ID, RealmID: s.realm, ClientID: app.Slug}
				if _, taken := q.GetOIDCClient(ctx, app.Slug); taken == nil {
					client.ClientID = app.Slug + "-" + lkcrypto.Token("", 4)
				}
			case err != nil:
				return err
			default:
				client = existing
			}
			client.Public, client.RedirectURIs, client.LogoutURIs = in.Public, in.RedirectURIs, in.LogoutURIs
			switch {
			case in.Public:
				client.SecretHash = nil
			case client.SecretHash == nil:
				secret = lkcrypto.Token("lkc_", 32)
				client.SecretHash = hashClientSecret(secret)
			}
			return q.UpsertOIDCClient(ctx, &client)
		})
	return client, secret, err
}

// RotateOIDCSecret issues a new client secret (shown once); the old one
// stops working immediately.
func (s *Service) RotateOIDCSecret(ctx context.Context, a Actor, appSlug string) (string, error) {
	secret := lkcrypto.Token("lkc_", 32)
	var appID string
	err := s.do(ctx, a, change{action: "app.oidc_secret_rotated", targetType: "app", targetID: func() string { return appID }},
		func(q *store.Queries) error {
			app, err := q.GetAppBySlug(ctx, s.realm, appSlug)
			if err != nil {
				return err
			}
			appID = app.ID
			c, err := q.GetOIDCClientByApp(ctx, app.ID)
			if err != nil {
				return err
			}
			if c.Public {
				return &ValidationError{Fields: []FieldError{{"public", "public clients have no secret"}}}
			}
			c.SecretHash = hashClientSecret(secret)
			return q.UpsertOIDCClient(ctx, &c)
		})
	return secret, err
}

// DeleteOIDCClient removes an app's client and revokes its tokens.
func (s *Service) DeleteOIDCClient(ctx context.Context, a Actor, appSlug string) error {
	var appID string
	return s.do(ctx, a, change{action: "app.oidc_client_deleted", targetType: "app", targetID: func() string { return appID }},
		func(q *store.Queries) error {
			app, err := q.GetAppBySlug(ctx, s.realm, appSlug)
			if err != nil {
				return err
			}
			appID = app.ID
			return q.DeleteOIDCClient(ctx, app.ID)
		})
}

// GetOIDCClient returns an app's client (ErrNotFound if it has none).
func (s *Service) GetOIDCClient(ctx context.Context, appSlug string) (OIDCClient, error) {
	app, err := s.GetApp(ctx, appSlug)
	if err != nil {
		return OIDCClient{}, err
	}
	return s.st.Q().GetOIDCClientByApp(ctx, app.ID)
}

// OIDCClientByID looks a client up by client_id.
func (s *Service) OIDCClientByID(ctx context.Context, clientID string) (OIDCClient, error) {
	c, err := s.st.Q().GetOIDCClient(ctx, clientID)
	if err == nil && c.RealmID != s.realm {
		return OIDCClient{}, store.ErrNotFound
	}
	return c, err
}

// CheckOIDCSecret verifies a confidential client's secret.
func CheckOIDCSecret(c OIDCClient, secret string) bool {
	return !c.Public && c.SecretHash != nil && subtle.ConstantTimeCompare(hashClientSecret(secret), c.SecretHash) == 1
}

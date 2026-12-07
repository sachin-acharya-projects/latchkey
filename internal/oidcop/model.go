package oidcop

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/sachin-acharya-projects/latchkey/internal/core"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// authRequest adapts a stored request to op.AuthRequest.
type authRequest struct {
	row     store.OIDCAuthRequest
	req     oidc.AuthRequest
	created time.Time
}

func newAuthRequest(row store.OIDCAuthRequest) (*authRequest, error) {
	a := &authRequest{row: row}
	raw, _ := json.Marshal(row.Data["request"])
	if err := json.Unmarshal(raw, &a.req); err != nil {
		return nil, err
	}
	if s, ok := row.Data["created"].(string); ok {
		a.created, _ = time.Parse(time.RFC3339Nano, s)
	}
	return a, nil
}

func (a *authRequest) GetID() string                      { return a.row.ID }
func (a *authRequest) GetACR() string                     { return core.ACR(a.row.AMR) }
func (a *authRequest) GetAMR() []string                   { return a.row.AMR }
func (a *authRequest) GetAudience() []string              { return []string{a.req.ClientID} }
func (a *authRequest) GetClientID() string                { return a.req.ClientID }
func (a *authRequest) GetNonce() string                   { return a.req.Nonce }
func (a *authRequest) GetRedirectURI() string             { return a.req.RedirectURI }
func (a *authRequest) GetResponseType() oidc.ResponseType { return a.req.ResponseType }
func (a *authRequest) GetResponseMode() oidc.ResponseMode { return a.req.ResponseMode }
func (a *authRequest) GetScopes() []string                { return a.req.Scopes }
func (a *authRequest) GetState() string                   { return a.req.State }
func (a *authRequest) Done() bool                         { return a.row.Done }
func (a *authRequest) GetSubject() string {
	if a.row.UserID == nil {
		return ""
	}
	return *a.row.UserID
}
func (a *authRequest) GetAuthTime() time.Time {
	if a.row.AuthTime == nil {
		return time.Time{}
	}
	return *a.row.AuthTime
}
func (a *authRequest) GetCodeChallenge() *oidc.CodeChallenge {
	if a.req.CodeChallenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{Challenge: a.req.CodeChallenge, Method: a.req.CodeChallengeMethod}
}

// tokenGrant is what an access/refresh token or refresh request carries.
type tokenGrant struct {
	tok store.OIDCToken
}

func (t *tokenGrant) GetAMR() []string            { return t.tok.AMR }
func (t *tokenGrant) GetAudience() []string       { return t.tok.Audience }
func (t *tokenGrant) GetAuthTime() time.Time      { return t.tok.AuthTime }
func (t *tokenGrant) GetClientID() string         { return t.tok.ClientID }
func (t *tokenGrant) GetScopes() []string         { return t.tok.Scopes }
func (t *tokenGrant) GetSubject() string          { return t.tok.UserID }
func (t *tokenGrant) SetCurrentScopes(s []string) { t.tok.Scopes = s }

// client adapts an app's client registration to op.Client.
type client struct {
	c        store.OIDCClient
	loginURL string
}

func (c *client) GetID() string                    { return c.c.ClientID }
func (c *client) RedirectURIs() []string           { return c.c.RedirectURIs }
func (c *client) PostLogoutRedirectURIs() []string { return c.c.LogoutURIs }
func (c *client) ApplicationType() op.ApplicationType {
	if !c.c.Public {
		return op.ApplicationTypeWeb
	}
	for _, u := range c.c.RedirectURIs {
		p, err := url.Parse(u)
		if err == nil && (p.Scheme != "http" && p.Scheme != "https" || p.Hostname() == "localhost" || p.Hostname() == "127.0.0.1") {
			return op.ApplicationTypeNative // CLI or mobile app
		}
	}
	return op.ApplicationTypeUserAgent // single-page app
}
func (c *client) AuthMethod() oidc.AuthMethod {
	if c.c.Public {
		return oidc.AuthMethodNone
	}
	return oidc.AuthMethodBasic // client_secret_post is accepted too (Config.AuthMethodPost)
}
func (c *client) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}
func (c *client) GrantTypes() []oidc.GrantType {
	return []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
}
func (c *client) LoginURL(id string) string           { return c.loginURL + "?id=" + url.QueryEscape(id) }
func (c *client) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeBearer }
func (c *client) IDTokenLifetime() time.Duration      { return time.Hour }

// DevMode allows http:// redirect URIs. They are only possible when an
// admin registered them explicitly (e.g. a LAN-only app without TLS).
func (c *client) DevMode() bool {
	return slices.ContainsFunc(c.c.RedirectURIs, func(u string) bool { return strings.HasPrefix(u, "http://") })
}
func (c *client) RestrictAdditionalIdTokenScopes() func([]string) []string { //nolint:revive // name set by op.Client
	return func(s []string) []string { return s }
}
func (c *client) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (c *client) IsScopeAllowed(scope string) bool { return scope == scopeGroups }

// IDTokenUserinfoClaimsAssertion puts profile/email/groups into the ID
// token too: many apps (Gitea, Portainer, …) read only the ID token.
func (c *client) IDTokenUserinfoClaimsAssertion() bool { return true }
func (c *client) ClockSkew() time.Duration             { return 0 }

const scopeGroups = "groups"

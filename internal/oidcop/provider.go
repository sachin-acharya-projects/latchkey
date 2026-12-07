// Package oidcop is Latchkey's OpenID Connect provider, built on the
// OpenID-certified zitadel/oidc library: the library handles the protocol,
// Latchkey supplies sign-in, access decisions, claims and storage.
package oidcop

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	"github.com/sachin-acharya-projects/latchkey/internal/httpx"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
	"github.com/sachin-acharya-projects/latchkey/internal/web"
)

// Endpoint paths (the issuer is the external URL itself).
const (
	authorizePath = "/oauth2/authorize"
	loginPath     = "/oauth2/login" // bridge from /authorize to Latchkey sign-in
)

// Provider serves discovery, /oauth2/* and the login bridge.
type Provider struct {
	op      *op.Provider
	stor    *storage
	auth    *core.Auth
	proxies *httpx.Proxies
	issuer  string
	log     *slog.Logger
}

// New builds the provider. cryptoKey encrypts opaque access tokens.
func New(issuer *url.URL, st *store.Store, svc *core.Service, auth *core.Auth, dec *core.Decider, keys *core.Keys,
	proxies *httpx.Proxies, cryptoKey [32]byte, log *slog.Logger) (*Provider, error) {
	iss := issuer.Scheme + "://" + issuer.Host
	s := &storage{st: st, svc: svc, dec: dec, keys: keys, realm: svc.Realm(), loginURL: loginPath}
	cfg := &op.Config{
		CryptoKey:             cryptoKey,
		CodeMethodS256:        true,
		AuthMethodPost:        true,
		GrantTypeRefreshToken: true,
		SupportedScopes:       []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess, scopeGroups},
		SupportedClaims: []string{"sub", "name", "given_name", "family_name", "preferred_username", "nickname", "email",
			"email_verified", "groups", "amr", "acr", "auth_time"},
	}
	opts := []op.Option{
		op.WithCustomEndpoints(op.NewEndpoint("oauth2/authorize"), op.NewEndpoint("oauth2/token"), op.NewEndpoint("oauth2/userinfo"),
			op.NewEndpoint("oauth2/revoke"), op.NewEndpoint("oauth2/end_session"), op.NewEndpoint("oauth2/jwks")),
		op.WithCustomIntrospectionEndpoint(op.NewEndpoint("oauth2/introspect")),
	}
	if issuer.Scheme == "http" {
		opts = append(opts, op.WithAllowInsecure()) // development / LAN-only setups
	}
	p, err := op.NewProvider(cfg, s, op.StaticIssuer(iss), opts...)
	if err != nil {
		return nil, err
	}
	return &Provider{op: p, stor: s, auth: auth, proxies: proxies, issuer: iss, log: log}, nil
}

// Issuer returns the issuer URL.
func (p *Provider) Issuer() string { return p.issuer }

// Register mounts the provider's routes on mux.
func (p *Provider) Register(mux *http.ServeMux) {
	mux.Handle("/.well-known/openid-configuration", p.op)
	mux.Handle("/oauth2/", p.op)
	mux.HandleFunc("GET "+loginPath, p.login)
}

// login runs after /authorize validated the request: it makes sure the
// user is signed in (recently enough), checks access to the app, and hands
// the request back to the library to issue the code.
func (p *Provider) login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.URL.Query().Get("id")
	ar, err := p.stor.AuthRequestByID(ctx, id)
	if err != nil {
		http.Error(w, "This sign-in request expired. Go back to the app and try again.", http.StatusBadRequest)
		return
	}
	a := ar.(*authRequest)
	self := loginPath + "?id=" + url.QueryEscape(id)
	toLogin := func(stepUp bool) {
		q := url.Values{"rd": {self}}
		if stepUp {
			q.Set("stepup", "1")
		}
		http.Redirect(w, r, "/login?"+q.Encode(), http.StatusFound)
	}

	sess, ok := p.session(r)
	prompt := a.req.Prompt
	switch {
	case !ok && slices.Contains(prompt, oidc.PromptNone):
		op.AuthRequestError(w, r, a, oidc.ErrLoginRequired(), p.op)
		return
	case !ok:
		toLogin(false)
		return
	case slices.Contains(prompt, oidc.PromptLogin) && !sess.AuthTime.After(a.created):
		toLogin(true) // the app asked for a fresh sign-in
		return
	case a.req.MaxAge != nil && time.Since(sess.AuthTime).Seconds() > float64(*a.req.MaxAge):
		toLogin(true)
		return
	}

	cl, err := p.stor.svc.OIDCClientByID(ctx, a.req.ClientID)
	if err != nil {
		op.AuthRequestError(w, r, a, oidc.ErrInvalidClient(), p.op)
		return
	}
	actx := authz.Context{IP: p.proxies.ClientIP(r), Authenticated: true, AMR: sess.AMR, ACR: sess.ACR, AuthTime: sess.AuthTime, Protocol: "oidc"}
	d, err := p.stor.dec.DecideUser(ctx, sess.UserID, cl.AppSlug+":access", "lk:"+cl.AppSlug, actx)
	if err != nil {
		p.log.Error("oidc: decision failed", "err", err)
		op.AuthRequestError(w, r, a, oidc.ErrServerError(), p.op)
		return
	}
	if !d.Allowed {
		if d.StepUp() && !slices.Contains(prompt, oidc.PromptNone) {
			toLogin(true)
			return
		}
		p.log.Info("oidc: access denied", "app", cl.AppSlug, "user", sess.UserID, "reason", d.Reason)
		op.AuthRequestError(w, r, a, oidc.ErrAccessDenied().WithDescription("your account has no access to this app"), p.op)
		return
	}
	if err := p.stor.st.Q().CompleteOIDCAuthRequest(ctx, id, sess.UserID, sess.AuthTime, sess.AMR); err != nil {
		op.AuthRequestError(w, r, a, oidc.ErrServerError(), p.op)
		return
	}
	http.Redirect(w, r, p.issuer+authorizePath+"/callback?id="+url.QueryEscape(id), http.StatusFound)
}

func (p *Provider) session(r *http.Request) (store.Session, bool) {
	c, err := r.Cookie(web.SessionCookie)
	if err != nil {
		return store.Session{}, false
	}
	s, err := p.auth.LookupSession(r.Context(), c.Value)
	return s, err == nil
}

// Run purges expired requests and tokens hourly until ctx ends.
func (p *Provider) Run(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := p.stor.st.Q().PurgeOIDC(ctx, time.Now().Add(-24*time.Hour)); err != nil {
				p.log.Warn("oidc: purge failed", "err", err)
			}
		}
	}
}

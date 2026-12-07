package oidcop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/sachin-acharya-projects/latchkey/internal/authn"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/httpx"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
	"github.com/sachin-acharya-projects/latchkey/internal/web"
)

var ctx = context.Background()

type env struct {
	t      *testing.T
	base   string
	svc    *core.Service
	auth   *core.Auth
	secret string
}

const redirect = "https://grafana.home.example/login/generic_oauth"

func setup(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(ctx, "sqlite://:memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var dec *core.Decider
	svc := core.New(st, store.DefaultRealm, func(c context.Context) { dec.Reload(c) })
	if dec, err = core.NewDecider(ctx, st, svc); err != nil {
		t.Fatal(err)
	}
	box, _ := lkcrypto.NewBox(bytes.Repeat([]byte{1}, 32))
	auth := core.NewAuth(st, svc, box, core.AuthConfig{Argon2: authn.Argon2Params{Memory: 1024, Time: 1, Threads: 1}})
	keys, err := core.NewKeys(ctx, st, svc, box, lkcrypto.RotationPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	proxies, _ := httpx.NewProxies(nil)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	ext, _ := url.Parse(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
	pages, err := web.New(web.Config{ExternalURL: ext}, svc, auth, dec, bytes.Repeat([]byte{2}, 32), proxies, log)
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(ext, st, svc, auth, dec, keys, proxies, [32]byte{3}, log)
	if err != nil {
		t.Fatal(err)
	}
	p.Register(mux)
	mux.Handle("/", pages.Handler())

	if _, err := svc.CreateApp(ctx, core.System, core.NewApp{Slug: "grafana", Name: "Grafana", Roles: []core.RoleSpec{
		{Slug: "viewer", Actions: []string{"grafana:view"}}, {Slug: "admin", Actions: []string{"grafana:*"}}}}); err != nil {
		t.Fatal(err)
	}
	_, secret, err := svc.SetOIDCClient(ctx, core.System, "grafana", core.OIDCClientInput{RedirectURIs: []string{redirect}})
	if err != nil || secret == "" {
		t.Fatalf("client: %v", err)
	}
	return &env{t: t, base: ext.String(), svc: svc, auth: auth, secret: secret}
}

func (e *env) user(name string, roles ...string) core.User {
	e.t.Helper()
	u, err := e.svc.CreateUser(ctx, core.System, core.NewUser{Username: name, Email: name + "@home.example"})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.auth.SetPassword(ctx, core.System, u.ID, "correct horse battery", false); err != nil {
		e.t.Fatal(err)
	}
	if len(roles) > 0 {
		if _, err := e.svc.CreateGrant(ctx, core.System, core.NewGrant{Principal: "user:" + u.ID, App: "grafana", Roles: roles}); err != nil {
			e.t.Fatal(err)
		}
	}
	return u
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// signIn runs the browser part of the code flow and returns the redirect
// to the app (with code or error).
func (e *env) signIn(username, verifier string, extra url.Values) *url.URL {
	e.t.Helper()
	jar, _ := cookiejar.New(nil)
	b := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {"grafana"}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {"openid profile email groups offline_access"}, "state": {"st4te"}, "nonce": {"n0nce"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	for k, v := range extra {
		q[k] = v
	}
	next := e.base + "/oauth2/authorize?" + q.Encode()
	for range 12 {
		u, _ := url.Parse(next)
		if u.Host == "grafana.home.example" {
			return u
		}
		var res *http.Response
		var err error
		if u.Path == "/login" {
			page, _ := b.Get(next)
			body, _ := io.ReadAll(page.Body)
			_ = page.Body.Close()
			m := csrfRe.FindSubmatch(body)
			if m == nil {
				e.t.Fatalf("login page without form: %s", body)
			}
			res, err = b.PostForm(e.base+"/login", url.Values{"csrf": {string(m[1])}, "username": {username},
				"password": {"correct horse battery"}, "rd": {u.Query().Get("rd")}})
		} else {
			res, err = b.Get(next)
		}
		if err != nil {
			e.t.Fatal(err)
		}
		_ = res.Body.Close()
		loc := res.Header.Get("Location")
		if loc == "" {
			e.t.Fatalf("flow stopped at %s with %d", next, res.StatusCode)
		}
		ref, _ := url.Parse(next)
		lu, _ := ref.Parse(loc)
		next = lu.String()
	}
	e.t.Fatal("too many redirects")
	return nil
}

func (e *env) token(form url.Values, secret string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.base+"/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("grafana", secret)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (e *env) getJSON(path, bearer string) (int, map[string]any) {
	req, _ := http.NewRequest("GET", e.base+path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestCodeFlow(t *testing.T) {
	e := setup(t)
	alice := e.user("alice", "viewer")
	e.user("bob") // no grant

	// Discovery.
	code, disc := e.getJSON("/.well-known/openid-configuration", "")
	if code != 200 || disc["issuer"] != e.base || disc["token_endpoint"] != e.base+"/oauth2/token" {
		t.Fatalf("discovery: %d %v", code, disc)
	}

	// Sign in and come back with a code.
	back := e.signIn("alice", "verifier-0123456789-0123456789-0123456789", nil)
	if back.Query().Get("state") != "st4te" || back.Query().Get("code") == "" {
		t.Fatalf("callback: %s", back)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "redirect_uri": {redirect},
		"code_verifier": {"verifier-0123456789-0123456789-0123456789"}}
	if st, out := e.token(form, "wrong-secret"); st != 401 || out["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %v", st, out)
	}
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("code_verifier", "not-the-verifier-0123456789-0123456789-01")
	if st, _ := e.token(bad, e.secret); st != 400 {
		t.Fatalf("wrong PKCE verifier: %d", st)
	}
	st, tok := e.token(form, e.secret)
	if st != 200 || tok["id_token"] == nil || tok["refresh_token"] == nil {
		t.Fatalf("token: %d %v", st, tok)
	}
	if st, _ := e.token(form, e.secret); st != 400 {
		t.Fatalf("code reuse must fail: %d", st)
	}

	// The ID token verifies against the published keys and carries claims.
	_, jwks := e.getJSON("/oauth2/jwks", "")
	raw, _ := json.Marshal(jwks)
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &set); err != nil || len(set.Keys) == 0 {
		t.Fatalf("jwks: %v", err)
	}
	jws, err := jose.ParseSignedCompact(tok["id_token"].(string), []jose.SignatureAlgorithm{jose.ES256, jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	keys := set.Key(jws.Signatures[0].Header.KeyID)
	if len(keys) == 0 {
		t.Fatal("ID token signed with an unpublished key")
	}
	payload, err := jws.Verify(keys[0])
	if err != nil {
		t.Fatalf("ID token signature: %v", err)
	}
	var claims map[string]any
	_ = json.Unmarshal(payload, &claims)
	if claims["iss"] != e.base || str(claims["aud"]) != "[grafana]" || claims["nonce"] != "n0nce" || claims["sub"] != alice.ID ||
		claims["preferred_username"] != "alice" || claims["email"] != "alice@home.example" {
		t.Fatalf("id token claims: %v", claims)
	}
	if g, _ := claims["groups"].([]any); len(g) != 1 || g[0] != "viewer" {
		t.Fatalf("groups claim: %v", claims["groups"])
	}

	// Userinfo with the access token.
	if st, ui := e.getJSON("/oauth2/userinfo", tok["access_token"].(string)); st != 200 || ui["preferred_username"] != "alice" {
		t.Fatalf("userinfo: %d %v", st, ui)
	}

	// Refresh rotates; reusing the old refresh token revokes the chain.
	r1 := tok["refresh_token"].(string)
	st, t2 := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r1}}, e.secret)
	if st != 200 || t2["refresh_token"] == r1 {
		t.Fatalf("refresh: %d %v", st, t2)
	}
	if st, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r1}}, e.secret); st != 400 {
		t.Fatalf("reused refresh token: %d", st)
	}
	if st, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {t2["refresh_token"].(string)}}, e.secret); st != 400 {
		t.Fatalf("after reuse the whole chain must be revoked: %d", st)
	}

	// Disabling the user ends refresh.
	back = e.signIn("alice", "verifier-0123456789-0123456789-0123456789", nil)
	form.Set("code", back.Query().Get("code"))
	_, tok = e.token(form, e.secret)
	if _, err := e.svc.SetUserStatus(ctx, core.System, alice.ID, "disabled", "test"); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, e.secret); st != 400 {
		t.Fatalf("refresh for a disabled user: %d", st)
	}
	if st, _ := e.getJSON("/oauth2/userinfo", tok["access_token"].(string)); st == 200 {
		t.Fatal("userinfo for a disabled user")
	}

	// No grant: the app receives access_denied.
	back = e.signIn("bob", "verifier-0123456789-0123456789-0123456789", nil)
	if back.Query().Get("error") != "access_denied" || back.Query().Get("state") != "st4te" {
		t.Fatalf("bob: %s", back)
	}
}

func TestAuthorizeRejectsBadRequests(t *testing.T) {
	e := setup(t)
	noRedirects := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for name, q := range map[string]url.Values{
		"unregistered redirect": {"client_id": {"grafana"}, "redirect_uri": {"https://evil.example/cb"}, "response_type": {"code"}, "scope": {"openid"}},
		"unknown client":        {"client_id": {"nope"}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid"}},
	} {
		res, err := noRedirects.Get(e.base + "/oauth2/authorize?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if loc := res.Header.Get("Location"); strings.HasPrefix(loc, "https://evil.example") {
			t.Fatalf("%s: redirected to an unregistered URL", name)
		}
		if res.StatusCode < 400 && res.StatusCode != http.StatusFound {
			t.Fatalf("%s: %d", name, res.StatusCode)
		}
	}
}

func str(v any) string {
	b, _ := json.Marshal(v)
	return strings.ReplaceAll(strings.Trim(string(b), "\""), "\"", "")
}

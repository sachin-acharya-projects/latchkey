package fwdauth

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authn"
	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/httpx"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
	"github.com/sachin-acharya-projects/latchkey/internal/web"
)

var ctx = context.Background()

type rig struct {
	t    *testing.T
	base string // http://localhost:PORT (passkeys need a domain, not an IP)
	srv  *httptest.Server
	svc  *core.Service
	auth *core.Auth
}

func newRig(t *testing.T) *rig {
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
	if err := svc.EnsureBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	box, _ := lkcrypto.NewBox(bytes.Repeat([]byte{3}, 32))
	auth := core.NewAuth(st, svc, box, core.AuthConfig{Argon2: authn.Argon2Params{Memory: 1024, Time: 1, Threads: 1}})
	proxies, _ := httpx.NewProxies([]string{"127.0.0.0/8"}) // the test client plays Caddy
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := http.NewServeMux()
	srv := httptest.NewUnstartedServer(mux)
	srv.Start()
	t.Cleanup(srv.Close)
	ext, _ := url.Parse(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
	pages, err := web.New(web.Config{ExternalURL: ext}, svc, auth, dec, bytes.Repeat([]byte{4}, 32), proxies, log)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := core.NewPasskeys(st, svc, auth, ext, "Latchkey")
	if err != nil {
		t.Fatal(err)
	}
	pages.WithPasskeys(pk)
	mux.Handle("GET /fwd/verify", New(svc, auth, dec, proxies, ext, log))
	mux.Handle("/", pages.Handler())
	return &rig{t: t, base: ext.String(), srv: srv, svc: svc, auth: auth}
}

// browser is a cookie-keeping client that does not follow redirects.
func (r *rig) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (r *rig) get(c *http.Client, path string, hdr ...string) (*http.Response, string) {
	r.t.Helper()
	req, _ := http.NewRequest("GET", r.base+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := c.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (r *rig) post(c *http.Client, path string, form url.Values) (*http.Response, string) {
	r.t.Helper()
	if form.Get("csrf") == "" {
		_, page := r.get(c, "/login")
		if m := csrfRe.FindStringSubmatch(page); m != nil {
			form.Set("csrf", m[1])
		}
	}
	res, err := c.PostForm(r.base+path, form)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

// verify plays Caddy: ask /fwd/verify about a request to host+uri, passing
// the browser's cookies along like forward_auth does.
func (r *rig) verify(c *http.Client, host, uri string, html bool) *http.Response {
	r.t.Helper()
	req, _ := http.NewRequest("GET", r.base+"/fwd/verify", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("X-Forwarded-Uri", uri)
	req.Header.Set("X-Forwarded-For", "192.168.1.50")
	if html {
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
	}
	u, _ := url.Parse(r.base)
	for _, ck := range c.Jar.Cookies(u) {
		req.AddCookie(ck)
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		r.t.Fatal(err)
	}
	_ = res.Body.Close()
	return res
}

func (r *rig) user(name, password string, groups ...string) core.User {
	r.t.Helper()
	u, err := r.svc.CreateUser(ctx, core.System, core.NewUser{Username: name})
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.auth.SetPassword(ctx, core.System, u.ID, password, false); err != nil {
		r.t.Fatal(err)
	}
	for _, g := range groups {
		if err := r.svc.AddMember(ctx, core.System, g, u.ID, nil); err != nil {
			r.t.Fatal(err)
		}
	}
	return u
}

func TestForwardAuthJourney(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.CreateApp(ctx, core.System, core.NewApp{Slug: "jellyfin", Name: "Jellyfin", Hosts: []string{"jellyfin.home.example"},
		Roles: []core.RoleSpec{{Slug: "viewer", Actions: []string{"jellyfin:stream"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.CreateGroup(ctx, core.System, core.NewGroup{Slug: "family", Name: "Family"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.CreateGrant(ctx, core.System, core.NewGrant{Principal: "group:family", App: "jellyfin", Roles: []string{"viewer"}}); err != nil {
		t.Fatal(err)
	}
	r.user("alice", "correct horse battery", "family")
	r.user("bob", "another fine passphrase")
	const host, uri = "jellyfin.home.example", "/web/index.html?x=1"

	alice := r.browser()
	// 1. Not signed in: browsers are sent to sign in, API clients get 401.
	res := r.verify(alice, host, uri, true)
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || loc.Path != "/login" || loc.Query().Get("rd") != "https://"+host+uri {
		t.Fatalf("want redirect to login with rd, got %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res := r.verify(alice, host, uri, false); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-browser: %d", res.StatusCode)
	}

	// 2. Sign in and get sent back to the app.
	res, _ = r.post(alice, "/login", url.Values{"username": {"alice"}, "password": {"correct horse battery"}, "rd": {"https://" + host + uri}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "https://"+host+uri {
		t.Fatalf("login redirect: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// 3. Now allowed, with identity headers for the app.
	res = r.verify(alice, host, uri, true)
	if res.StatusCode != 200 || res.Header.Get("Remote-User") != "alice" || res.Header.Get("Remote-Groups") != "viewer" {
		t.Fatalf("allowed: %d %v", res.StatusCode, res.Header)
	}
	for _, h := range identityHeaders {
		if _, ok := res.Header[http.CanonicalHeaderKey(h)]; !ok {
			t.Errorf("header %s must always be set so spoofed copies are overwritten", h)
		}
	}

	// 4. Bob has no grant: friendly 403.
	bob := r.browser()
	r.post(bob, "/login", url.Values{"username": {"bob"}, "password": {"another fine passphrase"}})
	if res := r.verify(bob, host, uri, true); res.StatusCode != http.StatusForbidden {
		t.Fatalf("bob: %d", res.StatusCode)
	}
	// 5. Unknown host: 404 with a hint.
	if res := r.verify(alice, "nope.home.example", "/", true); res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown host: %d", res.StatusCode)
	}
	// 6. Wrong password stays on the page; no session.
	eve := r.browser()
	if res, body := r.post(eve, "/login", url.Values{"username": {"alice"}, "password": {"wrong password!!"}}); res.StatusCode != 401 || !strings.Contains(body, "don&#39;t match") {
		t.Fatalf("wrong password: %d", res.StatusCode)
	}
	// 7. Open redirect is refused: after sign-in you land on your account page.
	res, _ = r.post(r.browser(), "/login", url.Values{"username": {"alice"}, "password": {"correct horse battery"}, "rd": {"https://evil.example/steal"}})
	if res.Header.Get("Location") != "/account" {
		t.Fatalf("open redirect: %q", res.Header.Get("Location"))
	}
	// 8. CSRF: a post without the token is rejected.
	if res, _ := r.post(r.browser(), "/login", url.Values{"csrf": {"forged-token-forged-token"}, "username": {"alice"}, "password": {"correct horse battery"}}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("csrf: %d", res.StatusCode)
	}
	// 9. A rule needing MFA turns a password-only session into a step-up.
	if _, err := r.svc.PutPolicy(ctx, core.System, authz.Policy{Name: "jellyfin needs mfa", Kind: authz.KindResource, AttachedTo: "jellyfin",
		Statements: []authz.Statement{{Effect: authz.Deny, Actions: []string{"jellyfin:*"}, Resources: []string{"lk:jellyfin"},
			Conditions: map[string]any{"auth.mfa": map[string]any{"ne": true}}}}}, 0); err != nil {
		t.Fatal(err)
	}
	res = r.verify(alice, host, uri, true)
	loc, _ = url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || loc.Query().Get("stepup") != "1" {
		t.Fatalf("step-up: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	// 10. Logging out ends access.
	r.post(alice, "/logout", url.Values{})
	if res := r.verify(alice, host, uri, false); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after logout: %d", res.StatusCode)
	}
}

var secretRe = regexp.MustCompile(`<code[^>]*>([A-Z2-7]{32})</code>`)

func TestAdminsMustEnrollMFA(t *testing.T) {
	r := newRig(t)
	owner, _, err := r.svc.CreateOwner(ctx, core.System, "sachin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.auth.SetPassword(ctx, core.System, owner.ID, "owner passphrase here", false); err != nil {
		t.Fatal(err)
	}
	b := r.browser()
	res, _ := r.post(b, "/login", url.Values{"username": {"sachin"}, "password": {"owner passphrase here"}})
	if res.Header.Get("Location") != "/login/enroll" {
		t.Fatalf("admin without MFA must be sent to enrollment, got %q", res.Header.Get("Location"))
	}
	if res, _ := r.get(b, "/account"); res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Fatalf("no session may exist before enrollment completes: %d", res.StatusCode)
	}
	_, page := r.get(b, "/login/enroll")
	m := secretRe.FindStringSubmatch(page)
	if m == nil || !strings.Contains(page, "data:image/png;base64,") {
		t.Fatalf("enrollment page lacks QR/secret:\n%s", page)
	}
	cred := regexp.MustCompile(`name="cred" value="([^"]+)"`).FindStringSubmatch(page)[1]
	csrf := csrfRe.FindStringSubmatch(page)[1]
	res, body := r.post(b, "/login/enroll", url.Values{"csrf": {csrf}, "cred": {cred}, "code": {authn.TOTPCodeAt(m[1], time.Now())}})
	if res.StatusCode != 200 || strings.Count(body, "<span>") != 10 {
		t.Fatalf("recovery codes page: %d", res.StatusCode)
	}
	res, _ = r.get(b, "/login/continue")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("continue: %d", res.StatusCode)
	}
	if _, body := r.get(b, "/account"); !strings.Contains(body, `Two-step verification</span><span class="v">On`) {
		t.Fatalf("account after enrollment:\n%s", body)
	}

	// Next sign-in asks for the code.
	b2 := r.browser()
	res, _ = r.post(b2, "/login", url.Values{"username": {"sachin"}, "password": {"owner passphrase here"}})
	if res.Header.Get("Location") != "/login/mfa" {
		t.Fatalf("second sign-in should ask for a code: %q", res.Header.Get("Location"))
	}
	_, page = r.get(b2, "/login/mfa")
	csrf = csrfRe.FindStringSubmatch(page)[1]
	if res, _ := r.post(b2, "/login/mfa", url.Values{"csrf": {csrf}, "code": {"000000"}}); res.StatusCode != 401 {
		t.Fatalf("wrong code: %d", res.StatusCode)
	}
	code := authn.TOTPCodeAt(m[1], time.Now().Add(30*time.Second)) // the enrollment step is used up
	res, _ = r.post(b2, "/login/mfa", url.Values{"csrf": {csrf}, "code": {code}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/account" {
		t.Fatalf("mfa: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestOnlyTrustedProxiesMayAsk(t *testing.T) {
	proxies, _ := httpx.NewProxies([]string{"10.0.0.0/8"})
	h := &Handler{proxies: proxies}
	req := httptest.NewRequest("GET", "/fwd/verify", nil)
	req.RemoteAddr = "203.0.113.4:5555"
	req.Header.Set("X-Forwarded-Host", "jellyfin.home.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("untrusted caller: %d", rec.Code)
	}
}

// Chrome sends "Origin: null" on form posts when the page's referrer policy
// is no-referrer; the pages must use a policy that keeps Origin intact.
func TestReferrerPolicyKeepsOrigin(t *testing.T) {
	r := newRig(t)
	res, _ := r.get(r.browser(), "/login")
	if p := res.Header.Get("Referrer-Policy"); p == "no-referrer" || p == "" {
		t.Fatalf("Referrer-Policy %q breaks Chrome form posts (Origin: null)", p)
	}
}

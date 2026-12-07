package fwdauth

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/sachin-acharya-projects/latchkey/internal/core"
)

// ask plays Caddy for a non-browser request with extra headers.
func (r *rig) ask(host, method, uri, ip string, hdr ...string) *http.Response {
	r.t.Helper()
	req, _ := http.NewRequest("GET", r.srv.URL+"/fwd/verify", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("X-Forwarded-Uri", uri)
	req.Header.Set("X-Forwarded-Method", method)
	req.Header.Set("X-Forwarded-For", ip)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		r.t.Fatal(err)
	}
	_ = res.Body.Close()
	return res
}

func loadRules(t *testing.T, path, introspectURL string) core.RouteSettings {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatal(err)
	}
	var rs core.RouteSettings
	if err := yaml.Unmarshal(raw, &rs); err != nil {
		t.Fatal(err)
	}
	if rs.NativeAuth != nil && introspectURL != "" {
		rs.NativeAuth.IntrospectURL = introspectURL
	}
	return rs
}

func TestGiteaCLIThroughTheGate(t *testing.T) {
	r := newRig(t)
	// A fake Gitea that knows two tokens.
	var calls atomic.Int32
	gitea := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		switch req.Header.Get("Authorization") {
		case "token alice-token":
			_, _ = w.Write([]byte(`{"id":1,"login":"alice"}`))
		case "token stranger-token":
			_, _ = w.Write([]byte(`{"id":2,"login":"stranger"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer gitea.Close()

	if _, err := r.svc.CreateApp(ctx, core.System, core.NewApp{Slug: "gitea", Name: "Gitea", Hosts: []string{"gitea.home.example"},
		Roles: []core.RoleSpec{{Slug: "dev", Actions: []string{"gitea:repo.write"}}}}); err != nil {
		t.Fatal(err)
	}
	alice := r.user("alice", "correct horse battery")
	if _, err := r.svc.CreateGrant(ctx, core.System, core.NewGrant{Principal: "user:" + alice.ID, App: "gitea", Roles: []string{"dev"}}); err != nil {
		t.Fatal(err)
	}
	rs := loadRules(t, "../../examples/route-rules/gitea.yaml", gitea.URL+"/api/v1/user")
	if err := r.svc.SetRouteSettings(ctx, core.System, "gitea", rs); err != nil {
		t.Fatal(err)
	}
	const host = "gitea.home.example"

	// gt / tea API calls with alice's Gitea token: allowed, identified, never redirected.
	res := r.ask(host, "GET", "/api/v1/user", "100.64.0.5", "Authorization", "token alice-token")
	if res.StatusCode != 200 || res.Header.Get("Remote-User") != "alice" || res.Header.Get("Remote-Groups") != "dev" {
		t.Fatalf("gt with alice's token: %d %v", res.StatusCode, res.Header)
	}
	// git over HTTPS uses the same check; the answer is cached.
	before := calls.Load()
	if res := r.ask(host, "GET", "/alice/dotfiles.git/info/refs?service=git-upload-pack", "100.64.0.5", "Authorization", "token alice-token"); res.StatusCode != 200 {
		t.Fatalf("git clone: %d", res.StatusCode)
	}
	if calls.Load() != before {
		t.Fatal("second check with the same token should be served from cache")
	}
	// Bad token: 401 with a challenge (never a 302 to a login page).
	res = r.ask(host, "GET", "/api/v1/repos", "100.64.0.5", "Authorization", "token nope")
	if res.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(res.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("bad token: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
	// git's first request carries no credentials; it only retries after a
	// Basic challenge (found testing against real Gitea).
	res = r.ask(host, "GET", "/alice/dotfiles.git/info/refs?service=git-upload-pack", "100.64.0.5")
	if res.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(res.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("git without credentials must get a Basic challenge: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
	// A valid Gitea account with no Latchkey user is refused (unmapped: deny).
	if res := r.ask(host, "GET", "/api/v1/user", "100.64.0.5", "Authorization", "token stranger-token"); res.StatusCode != http.StatusForbidden {
		t.Fatalf("unmapped account: %d", res.StatusCode)
	}
	// The CLI's OAuth token exchange needs no session.
	if res := r.ask(host, "POST", "/login/oauth/access_token", "100.64.0.5"); res.StatusCode != 200 {
		t.Fatalf("oauth token exchange: %d", res.StatusCode)
	}
	// The web UI still requires Latchkey sign-in.
	if res := r.ask(host, "GET", "/explore/repos", "100.64.0.5", "Accept", "text/html"); res.StatusCode != http.StatusFound {
		t.Fatalf("web UI: %d", res.StatusCode)
	}
	// Grants still apply to app tokens: disable alice and her Gitea token stops working.
	if _, err := r.svc.SetUserStatus(ctx, core.System, alice.ID, "disabled", "test"); err != nil {
		t.Fatal(err)
	}
	if res := r.ask(host, "GET", "/api/v1/user", "100.64.0.5", "Authorization", "token alice-token"); res.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled alice's token: %d", res.StatusCode)
	}
	// Upstream down: fail closed with 503.
	gitea.Close()
	if res := r.ask(host, "GET", "/api/v1/user", "100.64.0.5", "Authorization", "token other-token"); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("upstream down: %d", res.StatusCode)
	}
}

func TestRegistryDockerLoginWithAPIKey(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.CreateApp(ctx, core.System, core.NewApp{Slug: "registry", Name: "Registry", Hosts: []string{"registry.home.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.CreateServiceAccount(ctx, core.System, "ci", "CI", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.CreateGrant(ctx, core.System, core.NewGrant{Principal: "sa:ci", App: "registry", Roles: []string{"user"}}); err != nil {
		t.Fatal(err)
	}
	_, token, err := r.svc.CreateAPIKey(ctx, core.System, core.NewAPIKey{Owner: "sa:ci", Name: "push"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.svc.SetRouteSettings(ctx, core.System, "registry", loadRules(t, "../../examples/route-rules/registry.yaml", "")); err != nil {
		t.Fatal(err)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:"+token))
	res := r.ask("registry.home.example", "GET", "/v2/", "172.18.0.9", "Authorization", basic)
	if res.StatusCode != 200 || res.Header.Get("Remote-User") != "sa:ci" {
		t.Fatalf("docker login with key: %d %v", res.StatusCode, res.Header)
	}
	res = r.ask("registry.home.example", "GET", "/v2/", "172.18.0.9")
	if res.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(res.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("docker needs a Basic challenge: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
}

func TestRouteRuleZonesAndValidation(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.CreateZone(ctx, core.System, core.NewZone{Slug: "lan", Name: "LAN", CIDRs: []string{"192.168.1.0/24"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.CreateApp(ctx, core.System, core.NewApp{Slug: "kuma", Name: "Uptime Kuma", Hosts: []string{"kuma.home.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.SetRouteSettings(ctx, core.System, "kuma", core.RouteSettings{Rules: []core.RouteRule{
		{Name: "status page", Paths: []string{"/status/*"}, Mode: core.ModePublic, Zones: []string{"lan"}}}}); err != nil {
		t.Fatal(err)
	}
	if res := r.ask("kuma.home.example", "GET", "/status/home", "192.168.1.7"); res.StatusCode != 200 {
		t.Fatalf("public page from LAN: %d", res.StatusCode)
	}
	if res := r.ask("kuma.home.example", "GET", "/status/home", "8.8.8.8"); res.StatusCode != http.StatusForbidden {
		t.Fatalf("public page from internet: %d", res.StatusCode)
	}
	err := r.svc.SetRouteSettings(ctx, core.System, "kuma", core.RouteSettings{Rules: []core.RouteRule{
		{Name: "", Paths: []string{"api"}, Mode: "open"},
		{Name: "trust", Paths: []string{"/x"}, Mode: core.ModeAppNative, Verifier: core.VerifierPassthrough},
		{Name: "ask", Paths: []string{"/y"}, Mode: core.ModeAppNative, Verifier: core.VerifierIntrospect, Zones: []string{"moon"}},
	}})
	if !core.IsValidation(err) {
		t.Fatalf("want validation error, got %v", err)
	}
	for _, want := range []string{"rules[0].name", "rules[0].paths", "rules[0].mode", "rules[1].verifier", "native_auth"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("validation should mention %s: %v", want, err)
		}
	}
}

package fwdauth

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"github.com/sachin-acharya-projects/latchkey/internal/authn/softkey"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
)

var metaCSRF = regexp.MustCompile(`<meta name="csrf" content="([^"]+)">`)

// jsonPost sends a same-origin fetch() like passkey.js does.
func (r *rig) jsonPost(c *http.Client, page, path string, body []byte, origin string) (int, []byte) {
	r.t.Helper()
	_, html := r.get(c, page)
	m := metaCSRF.FindStringSubmatch(html)
	if m == nil {
		r.t.Fatalf("no csrf meta on %s", page)
	}
	req, _ := http.NewRequest("POST", r.base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", m[1])
	req.Header.Set("Origin", origin)
	res, err := c.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func (r *rig) addPasskey(c *http.Client, a *softkey.Authenticator, label string) {
	r.t.Helper()
	code, opts := r.jsonPost(c, "/account/passkeys", "/account/passkeys/options", []byte("{}"), r.base)
	if code != 200 {
		r.t.Fatalf("registration options: %d %s", code, opts)
	}
	resp, err := a.Register(opts)
	if err != nil {
		r.t.Fatal(err)
	}
	if code, body := r.jsonPost(c, "/account/passkeys", "/account/passkeys/verify?label="+url.QueryEscape(label), resp, r.base); code != 200 {
		r.t.Fatalf("registration verify: %d %s", code, body)
	}
}

// passkeyLogin signs in with a passkey; it returns the HTTP status and redirect.
func (r *rig) passkeyLogin(c *http.Client, a *softkey.Authenticator, key *softkey.Key, rd string) (int, string) {
	r.t.Helper()
	req, _ := json.Marshal(map[string]any{"rd": rd})
	code, opts := r.jsonPost(c, "/login", "/login/passkey/options", req, r.base)
	if code != 200 {
		r.t.Fatalf("login options: %d %s", code, opts)
	}
	resp, err := a.Assert(opts, key)
	if err != nil {
		r.t.Fatal(err)
	}
	code, body := r.jsonPost(c, "/login", "/login/passkey/verify", resp, r.base)
	var out map[string]string
	_ = json.Unmarshal(body, &out)
	return code, out["redirect"]
}

func TestPasskeys(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.CreateApp(ctx, core.System, core.NewApp{Slug: "jellyfin", Name: "Jellyfin", Hosts: []string{"jellyfin.home.example"}}); err != nil {
		t.Fatal(err)
	}
	alice := r.user("alice", "correct horse battery")
	if _, err := r.svc.CreateGrant(ctx, core.System, core.NewGrant{Principal: "user:" + alice.ID, App: "jellyfin", Roles: []string{"user"}}); err != nil {
		t.Fatal(err)
	}
	ext, _ := url.Parse(r.base)
	phone := &softkey.Authenticator{RPID: ext.Hostname(), Origin: r.base, BackupEligible: true}

	// Add a passkey from a signed-in session.
	b := r.browser()
	r.post(b, "/login", url.Values{"username": {"alice"}, "password": {"correct horse battery"}})
	r.addPasskey(b, phone, "Phone")
	if _, body := r.get(b, "/account/passkeys"); !regexp.MustCompile(`Phone`).MatchString(body) {
		t.Fatal("passkey not listed")
	}

	// Usernameless sign-in from a fresh browser, straight back to the app.
	fresh := r.browser()
	code, loc := r.passkeyLogin(fresh, phone, nil, "https://jellyfin.home.example/web/")
	if code != 200 || loc != "https://jellyfin.home.example/web/" {
		t.Fatalf("passkey sign-in: %d %q", code, loc)
	}
	if res := r.verify(fresh, "jellyfin.home.example", "/web/", true); res.StatusCode != 200 || res.Header.Get("Remote-User") != "alice" {
		t.Fatalf("access after passkey sign-in: %d", res.StatusCode)
	}

	// A passkey with user verification satisfies "must use MFA" rules.
	if _, err := r.svc.CreateGrant(ctx, core.System, core.NewGrant{Principal: "user:" + alice.ID, App: core.AdminApp, Roles: []string{"owner"}}); err != nil {
		t.Fatal(err)
	}
	pw := r.browser()
	if res, body := r.post(pw, "/login", url.Values{"username": {"alice"}, "password": {"correct horse battery"}}); res.StatusCode != 401 || !regexp.MustCompile(`passkey`).MatchString(body) {
		t.Fatalf("admin with a passkey signing in by password should be pointed to the passkey: %d", res.StatusCode)
	}
	if code, loc := r.passkeyLogin(r.browser(), phone, nil, ""); code != 200 || loc != "/account" {
		t.Fatalf("admin passkey sign-in (counts as MFA): %d %q", code, loc)
	}

	// Attacks.
	evil := &softkey.Authenticator{RPID: phone.RPID, Origin: "https://evil.example", Keys: phone.Keys}
	if code, _ := r.passkeyLogin(r.browser(), evil, nil, ""); code != 401 {
		t.Fatalf("phishing origin accepted: %d", code)
	}
	phone.Keys[0].SetCounter(0) // replayed/cloned authenticator: counter goes backwards
	if code, _ := r.passkeyLogin(r.browser(), phone, nil, ""); code != 401 {
		t.Fatalf("cloned key (counter went backwards) accepted: %d", code)
	}
	phone.Keys[0].SetCounter(100)
	if code, _ := r.jsonPost(r.browser(), "/login", "/login/passkey/options", []byte("{}"), "https://evil.example"); code != 403 {
		t.Fatalf("cross-site request accepted: %d", code)
	}
	// Adding a passkey requires a signed-in session.
	if code, _ := r.jsonPost(r.browser(), "/login", "/account/passkeys/options", []byte("{}"), r.base); code != 401 {
		t.Fatalf("passkey registration without a session: %d", code)
	}
	// An admin removes the lost phone's passkey; it stops working.
	creds, _ := r.auth.Credentials(ctx, alice.ID)
	for _, c := range creds {
		if c.Type == "webauthn" {
			if err := r.auth.RemoveCredential(ctx, core.System, alice.ID, c.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if code, _ := r.passkeyLogin(r.browser(), phone, nil, ""); code != 401 {
		t.Fatalf("removed passkey still works: %d", code)
	}
}

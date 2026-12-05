package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sachin-acharya-projects/latchkey/internal/core"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

type harness struct {
	t     *testing.T
	srv   *httptest.Server
	svc   *core.Service
	owner string // token
	ownID string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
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
	owner, token, err := svc.CreateOwner(ctx, core.Actor{ID: "cli"}, "sachin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	// httptest connects from 127.0.0.1, which we trust as a proxy here.
	s, err := New(svc, dec, slog.New(slog.NewTextHandler(io.Discard, nil)), []string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return &harness{t: t, srv: srv, svc: svc, owner: token, ownID: owner.ID}
}

type resp struct {
	status int
	body   map[string]any
}

func (h *harness) do(token, method, path string, body any, hdr ...string) resp {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.srv.URL+"/api/v1"+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out := resp{status: res.StatusCode, body: map[string]any{}}
	raw, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (h *harness) want(r resp, status int) resp {
	h.t.Helper()
	if r.status != status {
		h.t.Fatalf("status %d, want %d: %v", r.status, status, r.body)
	}
	return r
}

func fieldErrs(r resp) string {
	var fs []string
	errs, _ := r.body["errors"].([]any)
	for _, e := range errs {
		fs = append(fs, e.(map[string]any)["field"].(string))
	}
	return strings.Join(fs, ",")
}

func TestAPI(t *testing.T) {
	h := newHarness(t)
	O := h.owner

	// Authentication.
	h.want(h.do("", "GET", "/users", nil), 401)
	h.want(h.do("lkk_nope_nope", "GET", "/users", nil), 401)
	me := h.want(h.do(O, "GET", "/me", nil, "X-Forwarded-For", "100.64.1.2"), 200)
	if me.body["principal"] != "user:"+h.ownID || me.body["ip"] != "100.64.1.2" {
		t.Fatalf("me: %v", me.body)
	}

	// Build a home setup through the API.
	h.want(h.do(O, "POST", "/zones", map[string]any{"slug": "lan", "name": "LAN", "cidrs": []string{"192.168.1.0/24"}}), 201)
	app := h.want(h.do(O, "POST", "/apps", map[string]any{"slug": "jellyfin", "name": "Jellyfin", "hosts": []string{"jellyfin.home.example"},
		"roles": []map[string]any{{"slug": "viewer", "name": "Viewer", "actions": []string{"jellyfin:stream"}}}}), 201)
	if hosts := app.body["hosts"].([]any); len(hosts) != 1 {
		t.Fatalf("app: %v", app.body)
	}
	alice := h.want(h.do(O, "POST", "/users", map[string]any{"username": "alice", "email": "alice@example.com"}), 201)
	aliceID := alice.body["id"].(string)
	h.want(h.do(O, "POST", "/groups", map[string]any{"slug": "family", "name": "Family"}), 201)
	h.want(h.do(O, "POST", "/groups", map[string]any{"slug": "admins", "name": "Admins"}), 201)
	h.want(h.do(O, "PUT", "/groups/family/members/"+aliceID, nil), 204)

	// Dry run shows the effect without saving.
	sim := h.want(h.do(O, "POST", "/grants?dry_run=true", map[string]any{"principal": "group:family", "app": "jellyfin", "roles": []string{"viewer"}}), 200)
	if sim.body["gained"].(float64) != 1 {
		t.Fatalf("dry run: %v", sim.body)
	}
	if gs := h.want(h.do(O, "GET", "/grants?app=jellyfin", nil), 200); len(gs.body["data"].([]any)) != 0 {
		t.Fatal("dry run saved a grant")
	}
	h.want(h.do(O, "POST", "/grants", map[string]any{"principal": "group:family", "app": "jellyfin", "roles": []string{"viewer"},
		"conditions": map[string]any{"network.zone": map[string]any{"in": []string{"lan"}}}}), 201)
	ex := h.want(h.do(O, "POST", "/access/explain", map[string]any{"subject": "user:" + aliceID, "resource": "lk:jellyfin", "ip": "192.168.1.9"}), 200)
	if ex.body["allowed"] != true {
		t.Fatalf("explain: %v", ex.body)
	}
	ex = h.want(h.do(O, "POST", "/access/explain", map[string]any{"subject": "user:" + aliceID, "resource": "lk:jellyfin", "ip": "8.8.8.8"}), 200)
	if ex.body["allowed"] != false {
		t.Fatalf("explain from internet: %v", ex.body)
	}

	// Validation errors name the fields; unknown JSON fields are rejected.
	bad := h.want(h.do(O, "POST", "/apps", map[string]any{"slug": "Bad Slug", "name": "", "hosts": []string{"http://x/"}}), 422)
	if fe := fieldErrs(bad); !strings.Contains(fe, "slug") || !strings.Contains(fe, "name") || !strings.Contains(fe, "hosts[0]") {
		t.Fatalf("fields: %s", fe)
	}
	h.want(h.do(O, "POST", "/users", map[string]any{"username": "x1y", "admin": true}), 400)
	h.want(h.do(O, "POST", "/users", map[string]any{"username": "ALICE"}), 422)

	// Optimistic concurrency.
	h.want(h.do(O, "PATCH", "/users/"+aliceID, map[string]any{"display_name": "Alice"}), 422) // version missing
	h.want(h.do(O, "PATCH", "/users/"+aliceID, map[string]any{"version": 1, "display_name": "Alice A."}), 200)
	h.want(h.do(O, "PATCH", "/users/"+aliceID, map[string]any{"version": 1, "display_name": "Al"}), 412)

	// A viewer can read but not write.
	viewer := h.want(h.do(O, "POST", "/users", map[string]any{"username": "vera"}), 201).body["id"].(string)
	h.want(h.do(O, "POST", "/grants", map[string]any{"principal": "user:" + viewer, "app": "latchkey", "roles": []string{"viewer"}}), 201)
	vk := h.want(h.do(O, "POST", "/api-keys", map[string]any{"owner": "user:" + viewer, "name": "vera laptop"}), 201).body["token"].(string)
	h.want(h.do(vk, "GET", "/users", nil), 200)
	h.want(h.do(vk, "POST", "/users", map[string]any{"username": "eve"}), 403)
	h.want(h.do(vk, "GET", "/audit", nil), 403)

	// A scoped key is limited even for the owner.
	ro := h.want(h.do(O, "POST", "/api-keys", map[string]any{"owner": "user:" + h.ownID, "name": "read only", "scopes": []string{"latchkey:*.read"}}), 201).body["token"].(string)
	h.want(h.do(ro, "GET", "/apps", nil), 200)
	if r := h.want(h.do(ro, "POST", "/groups", map[string]any{"slug": "x2", "name": "X"}), 403); !strings.Contains(r.body["title"].(string), "scope") {
		t.Fatalf("scope error: %v", r.body)
	}

	// Delegation: helper may manage members of "family" only.
	helper := h.want(h.do(O, "POST", "/users", map[string]any{"username": "helper"}), 201).body["id"].(string)
	h.want(h.do(O, "POST", "/policies", map[string]any{"name": "helper manages family", "kind": "identity", "attached_to": "user:" + helper,
		"statements": []map[string]any{{"effect": "allow", "actions": []string{"latchkey:groups.members"}, "resources": []string{"lk:latchkey/groups/family"}}}}), 201)
	hk := h.want(h.do(O, "POST", "/api-keys", map[string]any{"owner": "user:" + helper, "name": "helper"}), 201).body["token"].(string)
	h.want(h.do(hk, "PUT", "/groups/family/members/"+viewer, nil), 204)
	h.want(h.do(hk, "PUT", "/groups/admins/members/"+viewer, nil), 403)

	// Disabling a user immediately invalidates their keys.
	h.want(h.do(O, "PUT", "/users/"+viewer+"/status", map[string]any{"status": "disabled", "reason": "left"}), 200)
	h.want(h.do(vk, "GET", "/users", nil), 401)
	h.want(h.do(O, "PUT", "/users/"+h.ownID+"/status", map[string]any{"status": "disabled"}), 422) // not yourself
	h.want(h.do(O, "DELETE", "/apps/latchkey", nil), 422)

	// The audit log records who did what, from where.
	audit := h.want(h.do(O, "GET", "/audit?action=user.disabled", nil, "X-Forwarded-For", "100.64.1.2"), 200)
	evs := audit.body["data"].([]any)
	if len(evs) != 1 || evs[0].(map[string]any)["actor"] != "user:"+h.ownID {
		t.Fatalf("audit: %v", evs)
	}
	h.want(h.do(O, "GET", "/users/"+store.NewID(), nil), 404)
}

func TestClientIPOnlyTrustsProxies(t *testing.T) {
	s := &Server{}
	for _, c := range []string{"172.16.0.0/12"} {
		s2, _ := New(nil, nil, nil, []string{c})
		s.trusted = s2.trusted
	}
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.5:1234", "1.2.3.4", "203.0.113.5"},              // untrusted peer: header ignored
		{"172.18.0.3:1234", "100.64.0.9", "100.64.0.9"},             // Caddy on the docker network
		{"172.18.0.3:1234", "6.6.6.6, 100.64.0.9", "100.64.0.9"},    // spoofed left-most entry ignored
		{"172.18.0.3:1234", "100.64.0.9, 172.18.0.7", "100.64.0.9"}, // skip trusted hops
		{"172.18.0.3:1234", "", "172.18.0.3"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := s.clientIP(r).String(); got != c.want {
			t.Errorf("%s + %q: got %s want %s", c.remote, c.xff, got, c.want)
		}
	}
}

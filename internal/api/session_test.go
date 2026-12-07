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

	"github.com/sachin-acharya-projects/latchkey/internal/authn"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// The console calls the API with the browser session instead of a key.
func TestConsoleSessionAuth(t *testing.T) {
	ctx := context.Background()
	st, _ := store.Open(ctx, "sqlite://:memory:")
	defer func() { _ = st.Close() }()
	_ = st.Migrate(ctx)
	var dec *core.Decider
	svc := core.New(st, store.DefaultRealm, func(c context.Context) { dec.Reload(c) })
	dec, _ = core.NewDecider(ctx, st, svc)
	owner, _, err := svc.CreateOwner(ctx, core.System, "sachin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := lkcrypto.NewBox(bytes.Repeat([]byte{1}, 32))
	auth := core.NewAuth(st, svc, box, core.AuthConfig{Argon2: authn.Argon2Params{Memory: 1024, Time: 1, Threads: 1}})
	_, sessTok, _ := auth.CreateSession(ctx, core.System, core.NewSession{UserID: owner.ID, AMR: []string{"pwd", "otp"}})
	a, _ := New(svc, dec, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	a.WithAuth(auth)
	srv := httptest.NewServer(a.Handler())
	defer srv.Close()

	call := func(method, path, csrf, origin string, body any) (int, map[string]any, []*http.Cookie) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, srv.URL+"/api/v1"+path, rd)
		req.AddCookie(&http.Cookie{Name: "lk_session", Value: sessTok})
		if csrf != "" {
			req.AddCookie(&http.Cookie{Name: "lk_csrf", Value: csrf})
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out, res.Cookies()
	}
	code, me, cookies := call("GET", "/me", "", "", nil)
	if code != 200 || me["username"] != "sachin" || me["csrf"] == nil || len(cookies) == 0 {
		t.Fatalf("me via session: %d %v", code, me)
	}
	csrf := me["csrf"].(string)
	body := map[string]any{"slug": "family", "name": "Family"}
	if code, _, _ := call("POST", "/groups", "", srv.URL, body); code != 403 {
		t.Fatalf("change without CSRF token: %d", code)
	}
	if code, _, _ := call("POST", "/groups", csrf, "https://evil.example", body); code != 403 {
		t.Fatalf("cross-site change: %d", code)
	}
	if code, out, _ := call("POST", "/groups", csrf, srv.URL, body); code != 201 {
		t.Fatalf("console change: %d %v", code, out)
	}
	if code, mx, _ := call("GET", "/access/matrix", "", "", nil); code != 200 || !strings.Contains(fmtJSON(mx), `"family"`) {
		t.Fatalf("matrix: %d", code)
	}
	if _, err := auth.SignOutEverywhere(ctx, core.System, owner.ID, ""); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := call("GET", "/me", "", "", nil); code != 401 {
		t.Fatalf("after sign-out: %d", code)
	}
}

func fmtJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

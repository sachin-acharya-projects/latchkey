package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sachin-acharya-projects/latchkey/internal/api"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// TestCLIAgainstServer drives the real commands against a real API server,
// the way an admin would manage Latchkey without the console.
func TestCLIAgainstServer(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://:memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var dec *core.Decider
	svc := core.New(st, store.DefaultRealm, func(c context.Context) { dec.Reload(c) })
	if dec, err = core.NewDecider(ctx, st, svc); err != nil {
		t.Fatal(err)
	}
	_, token, err := svc.CreateOwner(ctx, core.Actor{ID: "cli"}, "sachin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := api.New(svc, dec, slog.New(slog.NewTextHandler(io.Discard, nil)), []string{"127.0.0.0/8"})
	srv := httptest.NewServer(a.Handler())
	defer srv.Close()
	t.Setenv("LATCH_CLI_CONFIG", filepath.Join(t.TempDir(), "cli.json"))
	tokenFile := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenFile, []byte(token+"\n"), 0o600)

	var buf bytes.Buffer
	out = &buf
	defer func() { out = os.Stdout; jsonOutput = false }()
	run := func(cmd func([]string) error, args ...string) string {
		t.Helper()
		buf.Reset()
		jsonOutput = false
		if err := cmd(stripGlobalFlags(args)); err != nil {
			t.Fatalf("latch %v: %v", args, err)
		}
		return buf.String()
	}
	fails := func(cmd func([]string) error, want string, args ...string) {
		t.Helper()
		buf.Reset()
		err := cmd(stripGlobalFlags(args))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("latch %v: want error containing %q, got %v", args, want, err)
		}
	}

	if got := run(cmdLogin, "-server", srv.URL, "-token-file", tokenFile); !strings.Contains(got, "Logged in") {
		t.Fatal(got)
	}
	if info, _ := os.Stat(os.Getenv("LATCH_CLI_CONFIG")); info.Mode().Perm() != 0o600 {
		t.Fatalf("cli config must be 0600, is %v", info.Mode().Perm())
	}
	if got := run(cmdWhoami); !strings.Contains(got, "principal:") {
		t.Fatal(got)
	}

	// Build a home setup entirely from the CLI.
	run(cmdZones, "add", "lan", "192.168.1.0/24", "-name", "Home LAN")
	run(cmdApps, "add", "jellyfin", "-host", "jellyfin.home.example", "-role", "viewer=stream", "-role", "admin=*", "-category", "Media")
	if got := run(cmdApps, "get", "jellyfin"); !strings.Contains(got, "jellyfin:stream") || !strings.Contains(got, "jellyfin.home.example") {
		t.Fatalf("apps get:\n%s", got)
	}
	run(cmdGroups, "add", "family", "-name", "Family")
	run(cmdUsers, "add", "alice", "-email", "alice@example.com", "-group", "family")
	run(cmdUsers, "add", "bob")
	if got := run(cmdGroups, "members", "family"); !strings.Contains(got, "alice") {
		t.Fatalf("groups members:\n%s", got)
	}
	if got := run(cmdUsers, "list"); !strings.Contains(got, "alice@example.com") || !strings.Contains(got, "USERNAME") {
		t.Fatalf("users list:\n%s", got)
	}

	// Preview, then grant, with flags after positional arguments.
	if got := run(cmdGrant, "group:family", "jellyfin", "viewer", "-zone", "lan", "-dry-run"); !strings.Contains(got, "1 user(s) would gain access") {
		t.Fatalf("dry run:\n%s", got)
	}
	run(cmdGrant, "group:family", "jellyfin", "viewer", "-zone", "lan")
	run(cmdGrant, "bob", "jellyfin", "viewer", "-for", "7d")
	if got := run(cmdGrants, "list", "-app", "jellyfin"); !strings.Contains(got, "group:family") || strings.Count(got, "\n") != 3 {
		t.Fatalf("grants list:\n%s", got)
	}
	if got := run(cmdExplain, "alice", "jellyfin", "-ip", "192.168.1.20"); !strings.HasPrefix(got, "ALLOWED") {
		t.Fatalf("explain from LAN:\n%s", got)
	}
	if got := run(cmdExplain, "alice", "jellyfin", "-ip", "8.8.8.8"); !strings.HasPrefix(got, "DENIED") {
		t.Fatalf("explain from internet:\n%s", got)
	}

	if got := run(cmdAccess, "matrix"); !strings.Contains(got, "JELLYFIN") || !strings.Contains(got, "viewer*") {
		t.Fatalf("access matrix:\n%s", got)
	}
	if got := run(cmdAccess, "matrix", "-users"); !strings.Contains(got, "alice") {
		t.Fatalf("access matrix -users:\n%s", got)
	}

	// Machine-readable output.
	var users []map[string]any
	if err := json.Unmarshal([]byte(run(cmdUsers, "list", "--json")), &users); err != nil || len(users) != 3 {
		t.Fatalf("--json: %v %d", err, len(users))
	}

	// Policies from a file, previewed first.
	pf := filepath.Join(t.TempDir(), "p.yaml")
	_ = os.WriteFile(pf, []byte(`name: no jellyfin for bob
kind: identity
attached_to: user:`+users[2]["id"].(string)+`
statements:
  - {effect: deny, actions: ["jellyfin:*"], resources: ["lk:jellyfin", "lk:jellyfin/*"]}
`), 0o600)
	if got := run(cmdPolicies, "apply", "-f", pf, "-dry-run"); !strings.Contains(got, "would lose access") || !strings.Contains(got, "bob") {
		t.Fatalf("policy dry run:\n%s", got)
	}
	run(cmdPolicies, "apply", "-f", pf)
	if got := run(cmdExplain, "bob", "jellyfin"); !strings.Contains(got, "explicit deny") {
		t.Fatalf("bob after deny policy:\n%s", got)
	}

	// Accounts, machine identities, audit.
	run(cmdUsers, "disable", "alice", "-reason", "lost phone")
	if got := run(cmdUsers, "get", "alice"); !strings.Contains(got, "disabled") || !strings.Contains(got, "family") {
		t.Fatalf("users get:\n%s", got)
	}
	run(cmdServiceAccounts, "add", "backup", "-description", "nightly backup")
	if got := run(cmdKeys, "create", "backup key", "-owner", "sa:backup", "-scope", "latchkey:*.read", "-for", "90d"); !strings.Contains(got, "lkk_") {
		t.Fatalf("keys create:\n%s", got)
	}
	if got := run(cmdAudit, "-action", "user.disabled"); !strings.Contains(got, "user.disabled") {
		t.Fatalf("audit:\n%s", got)
	}

	// Helpful errors.
	fails(cmdGrant, "name at least one role", "bob", "jellyfin")
	fails(cmdGrant, "no user named", "nobody", "jellyfin", "viewer")
	fails(cmdUsers, "username", "add", "ALICE")
	fails(cmdUsers, "unknown command", "explode")
	fails(cmdGrant, "invalid duration", "bob", "jellyfin", "viewer", "-for", "soon")
}

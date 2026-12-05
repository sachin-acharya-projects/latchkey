package core

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

var ctx = context.Background()

type env struct {
	st  *store.Store
	svc *Service
	dec *Decider
	a   Actor
}

// setup uses SQLite, or a throwaway Postgres schema when
// LATCH_TEST_POSTGRES_DSN is set.
func setup(t *testing.T) *env {
	t.Helper()
	dsn := "sqlite://:memory:"
	if pg := os.Getenv("LATCH_TEST_POSTGRES_DSN"); pg != "" {
		admin, err := sql.Open("pgx", pg)
		if err != nil {
			t.Fatal(err)
		}
		schema := "core_" + strings.ReplaceAll(store.NewID()[24:], "-", "")
		if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); _ = admin.Close() })
		sep := "?"
		if strings.Contains(pg, "?") {
			sep = "&"
		}
		dsn = pg + sep + "search_path=" + schema
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	e := &env{st: st, a: Actor{ID: "cli"}}
	var dec *Decider
	e.svc = New(st, store.DefaultRealm, func(c context.Context) { dec.Reload(c) })
	if dec, err = NewDecider(ctx, st, e.svc); err != nil {
		t.Fatal(err)
	}
	dec.OnReloadError = func(err error) { t.Errorf("reload failed: %v", err) }
	e.dec = dec
	return e
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// wantFieldErr asserts err is a validation error mentioning field.
func wantFieldErr(t *testing.T, err error, field string) {
	t.Helper()
	var v *ValidationError
	if !errors.As(err, &v) {
		t.Fatalf("want validation error on %q, got %v", field, err)
	}
	for _, f := range v.Fields {
		if strings.HasPrefix(f.Field, field) {
			return
		}
	}
	t.Fatalf("want error on field %q, got %v", field, v)
}

func (e *env) can(t *testing.T, userID, action, ip string, amr ...string) authz.Decision {
	t.Helper()
	c := authz.Context{IP: netip.MustParseAddr(ip)}
	if len(amr) > 0 {
		c.Authenticated, c.AMR = true, amr
	}
	d, err := e.dec.DecideUser(ctx, userID, action, "lk:"+strings.Split(action, ":")[0], c)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestHomeServerScenario(t *testing.T) {
	e := setup(t)
	s, a := e.svc, e.a
	audit0 := 0

	must[Zone](t)(s.CreateZone(ctx, a, NewZone{Slug: "lan", Name: "Home LAN", CIDRs: []string{"192.168.1.0/24"}}))
	must[Zone](t)(s.CreateZone(ctx, a, NewZone{Slug: "tailnet", Name: "Tailnet", CIDRs: []string{"100.64.0.0/10"}}))
	_, err := s.CreateZone(ctx, a, NewZone{Slug: "internet", Name: "x", CIDRs: []string{"0.0.0.0/0"}})
	wantFieldErr(t, err, "slug")
	_, err = s.CreateZone(ctx, a, NewZone{Slug: "bad", Name: "Bad", CIDRs: []string{"192.168.1/24"}})
	wantFieldErr(t, err, "cidrs[0]")

	jf := must[App](t)(s.CreateApp(ctx, a, NewApp{Slug: "jellyfin", Name: "Jellyfin", Hosts: []string{"jellyfin.home.example"},
		AccountKey: "username", Roles: []RoleSpec{
			{Slug: "viewer", Name: "Viewer", Actions: []string{"jellyfin:stream"}, Default: true},
			{Slug: "admin", Name: "Admin", Actions: []string{"jellyfin:*"}},
		}}))
	_, err = s.CreateApp(ctx, a, NewApp{Slug: "Gitea!", Name: "", Hosts: []string{"https://gitea.home.example/"},
		Roles: []RoleSpec{{Slug: "dev", Actions: []string{"jellyfin:stream"}}}})
	for _, f := range []string{"slug", "name", "hosts[0]", "roles[0].actions"} {
		wantFieldErr(t, err, f)
	}
	_, err = s.CreateApp(ctx, a, NewApp{Slug: "jf2", Name: "JF2", Hosts: []string{"JELLYFIN.home.example"}})
	wantFieldErr(t, err, "host")
	if got, err := s.AppForHost(ctx, "jellyfin.home.example:443"); err != nil || got.ID != jf.ID {
		t.Fatalf("host lookup with port: %v", err)
	}

	alice := must[User](t)(s.CreateUser(ctx, a, NewUser{Username: "alice", Email: "alice@example.com"}))
	bob := must[User](t)(s.CreateUser(ctx, a, NewUser{Username: "bob"}))
	_, err = s.CreateUser(ctx, a, NewUser{Username: "ALICE"})
	wantFieldErr(t, err, "username")
	_, err = s.CreateUser(ctx, a, NewUser{Username: "carol", Email: "not-an-email"})
	wantFieldErr(t, err, "email")
	_, err = s.CreateUser(ctx, a, NewUser{Username: "dave", Email: "ALICE@example.com"})
	wantFieldErr(t, err, "email")

	must[Group](t)(s.CreateGroup(ctx, a, NewGroup{Slug: "household", Name: "Household"}))
	must[Group](t)(s.CreateGroup(ctx, a, NewGroup{Slug: "family", Name: "Family", ParentSlug: "household"}))
	_, err = s.CreateGroup(ctx, a, NewGroup{Slug: "kids", Name: "Kids", ParentSlug: "family"})
	wantFieldErr(t, err, "parent")
	if err := s.AddMember(ctx, a, "family", alice.ID, nil); err != nil {
		t.Fatal(err)
	}

	// Grant validation against real data.
	bad := []struct {
		in    NewGrant
		field string
	}{
		{NewGrant{Principal: "group:nope", App: "jellyfin", Roles: []string{"viewer"}}, "principal"},
		{NewGrant{Principal: "team:x", App: "jellyfin", Roles: []string{"viewer"}}, "principal"},
		{NewGrant{Principal: "group:family", App: "plex", Roles: []string{"viewer"}}, "app"},
		{NewGrant{Principal: "group:family", App: "jellyfin", Roles: []string{"owner"}}, "grant"},
		{NewGrant{Principal: "group:family", App: "jellyfin", Roles: []string{"viewer"},
			Conditions: map[string]any{"network.zone": map[string]any{"in": []any{"moon"}}}}, "conditions"},
		{NewGrant{Principal: "group:family", App: "jellyfin", Roles: []string{"viewer"},
			ExpiresAt: ptr(time.Now().Add(-time.Hour))}, "expires_at"},
	}
	for _, b := range bad {
		_, err := s.CreateGrant(ctx, a, b.in)
		wantFieldErr(t, err, b.field)
	}
	// Go-typed condition values ([]string) must work like JSON ones.
	must[Grant](t)(s.CreateGrant(ctx, a, NewGrant{Principal: "group:household", App: "jellyfin", Roles: []string{"viewer"},
		Conditions: map[string]any{"network.zone": map[string]any{"in": []string{"lan", "tailnet"}}}}))

	// Decisions: group via parent, zones resolved from the client IP.
	if d := e.can(t, alice.ID, "jellyfin:stream", "192.168.1.20"); !d.Allowed {
		t.Fatalf("alice on LAN:\n%s", d.Explain())
	}
	if d := e.can(t, alice.ID, "jellyfin:stream", "100.100.1.2"); !d.Allowed {
		t.Fatalf("alice on tailnet:\n%s", d.Explain())
	}
	if d := e.can(t, alice.ID, "jellyfin:stream", "8.8.8.8"); d.Allowed {
		t.Fatalf("alice from the internet must be denied:\n%s", d.Explain())
	}
	if d := e.can(t, bob.ID, "jellyfin:stream", "192.168.1.21"); d.Allowed {
		t.Fatal("bob has no grant")
	}

	// Disabling takes effect immediately, re-enabling restores access.
	must[User](t)(s.SetUserStatus(ctx, a, alice.ID, "disabled", "lost phone"))
	if d := e.can(t, alice.ID, "jellyfin:stream", "192.168.1.20"); d.Allowed || d.Reason != authz.ReasonSubjectInactive {
		t.Fatalf("disabled alice: %+v", d)
	}
	must[User](t)(s.SetUserStatus(ctx, a, alice.ID, "active", ""))

	// Admin actions require a passkey, via a resource policy.
	must[Grant](t)(s.CreateGrant(ctx, a, NewGrant{Principal: "user:" + bob.ID, App: "jellyfin", Roles: []string{"admin"}}))
	_, err = s.PutPolicy(ctx, a, authz.Policy{Name: "admin needs passkey", Kind: authz.KindResource, AttachedTo: "jellyfin",
		Statements: []authz.Statement{{Sid: "passkey", Effect: authz.Deny, Actions: []string{"jellyfin:admin*"}, Resources: []string{"lk:jellyfin"},
			Conditions: map[string]any{"auth.method": map[string]any{"not_in": []any{"hwk", "swk"}}}}}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d := e.can(t, bob.ID, "jellyfin:admin.users", "192.168.1.21", "pwd"); d.Allowed || !d.StepUp() {
		t.Fatalf("bob with password must be asked to step up:\n%s", d.Explain())
	}
	if d := e.can(t, bob.ID, "jellyfin:admin.users", "192.168.1.21", "swk"); !d.Allowed {
		t.Fatalf("bob with passkey:\n%s", d.Explain())
	}
	_, err = s.PutPolicy(ctx, a, authz.Policy{Name: "broken", Kind: authz.KindResource, AttachedTo: "nope",
		Statements: []authz.Statement{{Effect: "maybe"}}}, 0)
	wantFieldErr(t, err, "statements")
	wantFieldErr(t, err, "attached_to")

	// Deleting the group removes its grant: alice loses access.
	if err := s.DeleteGroup(ctx, a, "household"); err != nil {
		t.Fatal(err)
	}
	if d := e.can(t, alice.ID, "jellyfin:stream", "192.168.1.20"); d.Allowed {
		t.Fatal("grant of a deleted group must be gone")
	}

	// Optimistic concurrency.
	fresh := must[User](t)(s.GetUser(ctx, bob.ID))
	if _, err := s.UpdateUser(ctx, a, bob.ID, UserPatch{Version: fresh.Version, DisplayName: ptr("Bob B.")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(ctx, a, bob.ID, UserPatch{Version: fresh.Version, DisplayName: ptr("Robert")}); !errors.Is(err, ErrStale) {
		t.Fatalf("want stale, got %v", err)
	}

	// Every successful change is audited and queued; failed ones left no trace.
	n, err := e.st.Q().VerifyAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const successfulChanges = 2 + 1 + 2 + 2 + 1 + 1 + 2 + 1 + 1 + 1 + 1 // zones, app, users, groups, member, grant, status×2, grant, policy, delete, update
	if n-audit0 != successfulChanges {
		t.Fatalf("audit events = %d, want %d", n, successfulChanges)
	}
	evs, _ := e.st.Q().ClaimDue(ctx, 100)
	if len(evs) != successfulChanges {
		t.Fatalf("outbox events = %d, want %d", len(evs), successfulChanges)
	}
}

func TestZoneResolver(t *testing.T) {
	r := NewZoneResolver([]Zone{
		{Slug: "lan", CIDRs: []string{"192.168.1.0/24"}},
		{Slug: "trusted", CIDRs: []string{"192.168.1.10/32"}},
		{Slug: "v6", CIDRs: []string{"fd00::/8"}},
	})
	cases := map[string][]string{
		"192.168.1.10":       {"lan", "trusted"},
		"192.168.1.11":       {"lan"},
		"::ffff:192.168.1.5": {"lan"},
		"fd12::1":            {"v6"},
		"1.1.1.1":            {ZoneInternet},
	}
	for ip, want := range cases {
		got := r.Resolve(netip.MustParseAddr(ip))
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: got %v want %v", ip, got, want)
		}
	}
	if r.Resolve(netip.Addr{}) != nil {
		t.Error("invalid IP must resolve to no zones")
	}
}

func ptr[T any](v T) *T { return &v }

package access

import (
	"context"
	"testing"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

func TestSourceFromDatabase(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://:memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	q := st.Q()
	R := store.DefaultRealm
	app := store.App{RealmID: R, Slug: "jellyfin", Name: "Jellyfin", Enabled: true}
	must(t, q.CreateApp(ctx, &app))
	must(t, q.UpsertAppRole(ctx, &store.AppRole{AppID: app.ID, Slug: "viewer", Name: "Viewer", Actions: []string{"jellyfin:stream"}}))
	must(t, q.CreateGrant(ctx, &store.GrantRow{RealmID: R, Principal: "group:family", AppID: app.ID, Roles: []string{"viewer"}, Effect: "allow"}))
	must(t, q.CreatePolicy(ctx, &store.PolicyRow{RealmID: R, Name: "zone lock", Kind: "resource", AttachedTo: "jellyfin",
		Statements: []map[string]any{{"sid": "zone-lock", "effect": "deny", "actions": []any{"*"}, "resources": []any{"lk:jellyfin"},
			"conditions": map[string]any{"network.zone": map[string]any{"not_in": []any{"lan"}}}}}}))

	src, err := NewSource(ctx, st, R)
	if err != nil {
		t.Fatal(err)
	}
	eng := authz.NewEngine(src, nil)
	alice := authz.Subject{Type: "user", ID: "alice", Groups: []string{"family"}}
	ask := func(zone string) authz.Decision {
		return eng.Decide(authz.Request{Subject: alice, Action: "jellyfin:stream", Resource: "lk:jellyfin",
			Context: authz.Context{Zones: []string{zone}}})
	}
	if d := ask("lan"); !d.Allowed {
		t.Fatalf("lan should be allowed:\n%s", d.Explain())
	}
	if d := ask("internet"); d.Allowed || d.Reason != authz.ReasonExplicitDeny {
		t.Fatalf("internet should be denied:\n%s", d.Explain())
	}

	// An invalid stored policy must not replace the working set.
	must(t, q.CreatePolicy(ctx, &store.PolicyRow{RealmID: R, Name: "broken", Kind: "guardrail",
		Statements: []map[string]any{{"effect": "deny", "actions": []any{"*"}, "resources": []any{"*"},
			"conditions": map[string]any{"network.planet": "mars"}}}}))
	if err := src.Reload(ctx); err == nil {
		t.Fatal("reload should report the invalid policy")
	}
	if d := ask("lan"); !d.Allowed {
		t.Fatal("previous policy set must stay active after a failed reload")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

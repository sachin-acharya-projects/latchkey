package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// forEachDB runs fn against SQLite (always) and Postgres when
// LATCH_TEST_POSTGRES_DSN is set (each run gets a throwaway schema).
func forEachDB(t *testing.T, fn func(t *testing.T, s *Store)) {
	t.Run("sqlite", func(t *testing.T) {
		s, err := Open(context.Background(), "sqlite://:memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		mustMigrate(t, s)
		fn(t, s)
	})
	dsn := os.Getenv("LATCH_TEST_POSTGRES_DSN")
	if dsn == "" {
		return
	}
	t.Run("postgres", func(t *testing.T) {
		ctx := context.Background()
		admin, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = admin.Close() })
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		schema := "t_" + hex.EncodeToString(b)
		if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE") })
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		s, err := Open(ctx, dsn+sep+"search_path="+schema)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		mustMigrate(t, s)
		fn(t, s)
	})
}

func mustMigrate(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func ptr[T any](v T) *T { return &v }

var ctx = context.Background()

const R = DefaultRealm

func newUser(t *testing.T, q *Queries, name string) User {
	t.Helper()
	u := User{RealmID: R, Username: name, UsernameKey: strings.ToLower(name), Status: "active"}
	if err := q.CreateUser(ctx, &u); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestMigrateIsIdempotent(t *testing.T) {
	forEachDB(t, func(t *testing.T, s *Store) {
		mustMigrate(t, s) // second run
		st, err := s.MigrationStatuses(ctx)
		if err != nil || len(st) == 0 || !st[0].Applied {
			t.Fatalf("statuses %+v err %v", st, err)
		}
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM realms WHERE id=$1`, R).Scan(&n); err != nil || n != 1 {
			t.Fatalf("default realm count %d err %v", n, err)
		}
	})
}

func TestUsers(t *testing.T) {
	forEachDB(t, func(t *testing.T, s *Store) {
		q := s.Q()
		u := newUser(t, q, "Alice")
		u.Email, u.EmailKey = ptr("alice@example.com"), ptr("alice@example.com")
		u.Attributes = map[string]any{"team": "home", "age": 30}
		if err := q.UpdateUser(ctx, &u); err != nil || u.Version != 2 {
			t.Fatalf("update: %v v%d", err, u.Version)
		}
		got, err := q.GetUser(ctx, R, u.ID)
		if err != nil || got.Attributes["team"] != "home" || *got.Email != "alice@example.com" || got.Version != 2 {
			t.Fatalf("get: %+v %v", got, err)
		}
		if !got.CreatedAt.Equal(u.CreatedAt) {
			t.Fatalf("timestamp round trip: %v vs %v", got.CreatedAt, u.CreatedAt)
		}
		// duplicate normalized username
		dup := User{RealmID: R, Username: "ALICE", UsernameKey: "alice", Status: "active"}
		if err := q.CreateUser(ctx, &dup); !errors.Is(err, ErrConflict) {
			t.Fatalf("want conflict, got %v", err)
		}
		// stale write
		stale := got
		stale.Version = 1
		if err := q.UpdateUser(ctx, &stale); !errors.Is(err, ErrStale) {
			t.Fatalf("want stale, got %v", err)
		}
		missing := User{ID: NewID(), RealmID: R, Version: 1, Status: "active", Attributes: map[string]any{}}
		if err := q.UpdateUser(ctx, &missing); !errors.Is(err, ErrNotFound) {
			t.Fatalf("want not found, got %v", err)
		}
		if _, err := q.GetUserByUsernameKey(ctx, R, "alice"); err != nil {
			t.Fatal(err)
		}
		newUser(t, q, "bob")
		newUser(t, q, "carol_x")
		all, _ := q.ListUsers(ctx, R, UserFilter{})
		if len(all) != 3 {
			t.Fatalf("list %d", len(all))
		}
		page, _ := q.ListUsers(ctx, R, UserFilter{Limit: 2})
		next, _ := q.ListUsers(ctx, R, UserFilter{Limit: 2, After: page[1].ID})
		if len(page) != 2 || len(next) != 1 {
			t.Fatalf("pagination %d %d", len(page), len(next))
		}
		found, _ := q.ListUsers(ctx, R, UserFilter{Query: "EXAMPLE"})
		if len(found) != 1 || found[0].ID != u.ID {
			t.Fatalf("search by email: %d", len(found))
		}
		// '_' must be literal, not a wildcard
		if found, _ := q.ListUsers(ctx, R, UserFilter{Query: "l_c"}); len(found) != 0 {
			t.Fatalf("LIKE wildcard leaked: %d", len(found))
		}
		if err := q.DeleteUser(ctx, R, u.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := q.GetUser(ctx, R, u.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("want not found, got %v", err)
		}
	})
}

func TestGroupsAndEffectiveMembership(t *testing.T) {
	forEachDB(t, func(t *testing.T, s *Store) {
		q := s.Q()
		alice := newUser(t, q, "alice")
		parent := Group{RealmID: R, Slug: "household", Name: "Household"}
		if err := q.CreateGroup(ctx, &parent); err != nil {
			t.Fatal(err)
		}
		family := Group{RealmID: R, Slug: "family", Name: "Family", ParentID: &parent.ID}
		guests := Group{RealmID: R, Slug: "guests", Name: "Guests"}
		for _, g := range []*Group{&family, &guests} {
			if err := q.CreateGroup(ctx, g); err != nil {
				t.Fatal(err)
			}
		}
		if err := q.AddMember(ctx, Membership{GroupID: family.ID, UserID: alice.ID}); err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-time.Hour)
		if err := q.AddMember(ctx, Membership{GroupID: guests.ID, UserID: alice.ID, ExpiresAt: &past}); err != nil {
			t.Fatal(err)
		}
		slugs, err := q.EffectiveGroupSlugs(ctx, R, alice.ID)
		if err != nil || !slices.Equal(slugs, []string{"family", "household"}) {
			t.Fatalf("effective groups %v %v (expired guests must be excluded, parent included)", slugs, err)
		}
		if n, _ := q.CountChildGroups(ctx, R, parent.ID); n != 1 {
			t.Fatalf("children %d", n)
		}
		// re-adding refreshes instead of failing
		if err := q.AddMember(ctx, Membership{GroupID: guests.ID, UserID: alice.ID}); err != nil {
			t.Fatal(err)
		}
		slugs, _ = q.EffectiveGroupSlugs(ctx, R, alice.ID)
		if !slices.Contains(slugs, "guests") {
			t.Fatalf("refreshed membership missing: %v", slugs)
		}
		// deleting the parent detaches the child
		if err := q.DeleteGroup(ctx, R, parent.ID); err != nil {
			t.Fatal(err)
		}
		g, _ := q.GetGroupBySlug(ctx, R, "family")
		if g.ParentID != nil {
			t.Fatal("child still points at deleted parent")
		}
		if err := q.RemoveMember(ctx, family.ID, alice.ID); err != nil {
			t.Fatal(err)
		}
		if err := q.RemoveMember(ctx, family.ID, alice.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("want not found, got %v", err)
		}
	})
}

func TestAppsRolesGrantsPolicies(t *testing.T) {
	forEachDB(t, func(t *testing.T, s *Store) {
		q := s.Q()
		jf := App{RealmID: R, Slug: "jellyfin", Name: "Jellyfin", Enabled: true, AccountKey: "username"}
		gt := App{RealmID: R, Slug: "gitea", Name: "Gitea", Enabled: true}
		for _, a := range []*App{&jf, &gt} {
			if err := q.CreateApp(ctx, a); err != nil {
				t.Fatal(err)
			}
		}
		if err := q.SetAppHosts(ctx, R, jf.ID, []string{"Jellyfin.Home.Example"}); err != nil {
			t.Fatal(err)
		}
		if err := q.SetAppHosts(ctx, R, gt.ID, []string{"jellyfin.home.example"}); !errors.Is(err, ErrConflict) {
			t.Fatalf("two apps must not share a host: %v", err)
		}
		if a, err := q.GetAppByHost(ctx, R, "JELLYFIN.home.example"); err != nil || a.ID != jf.ID {
			t.Fatalf("host lookup %v", err)
		}
		viewer := AppRole{AppID: jf.ID, Slug: "viewer", Name: "Viewer", Actions: []string{"jellyfin:stream"}, IsDefault: true}
		if err := q.UpsertAppRole(ctx, &viewer); err != nil {
			t.Fatal(err)
		}
		firstID := viewer.ID
		viewer.ID = ""
		viewer.Actions = []string{"jellyfin:stream", "jellyfin:download"}
		if err := q.UpsertAppRole(ctx, &viewer); err != nil || viewer.ID != firstID {
			t.Fatalf("upsert must keep id: %v %s %s", err, viewer.ID, firstID)
		}
		if err := q.UpsertAppAction(ctx, AppAction{AppID: jf.ID, Name: "jellyfin:access"}); err != nil {
			t.Fatal(err)
		}
		roles, _ := q.AllAppRoles(ctx, R)
		if len(roles["jellyfin"]) != 1 || len(roles["jellyfin"][0].Actions) != 2 {
			t.Fatalf("roles %+v", roles)
		}
		g := GrantRow{RealmID: R, Principal: "group:family", AppID: jf.ID, Roles: []string{"viewer"}, Effect: "allow",
			Conditions: map[string]any{"network.zone": map[string]any{"in": []any{"lan"}}}}
		if err := q.CreateGrant(ctx, &g); err != nil {
			t.Fatal(err)
		}
		got, err := q.GetGrant(ctx, R, g.ID)
		if err != nil || got.AppSlug != "jellyfin" || got.Conditions["network.zone"] == nil {
			t.Fatalf("grant round trip %+v %v", got, err)
		}
		bad := GrantRow{RealmID: R, Principal: "user:x", AppID: jf.ID, Effect: "maybe"}
		if err := q.CreateGrant(ctx, &bad); err == nil {
			t.Fatal("check constraint on effect not enforced")
		}
		p := PolicyRow{RealmID: R, Name: "zone lock", Kind: "resource", AttachedTo: "jellyfin",
			Statements: []map[string]any{{"effect": "deny", "actions": []any{"*"}, "resources": []any{"lk:jellyfin"}}}}
		if err := q.CreatePolicy(ctx, &p); err != nil {
			t.Fatal(err)
		}
		ps, _ := q.ListPolicies(ctx, R)
		if len(ps) != 1 || ps[0].Statements[0]["effect"] != "deny" {
			t.Fatalf("policies %+v", ps)
		}
		// deleting the app cascades to hosts, roles and grants
		if err := q.DeleteApp(ctx, R, jf.ID); err != nil {
			t.Fatal(err)
		}
		if gs, _ := q.ListGrants(ctx, R, GrantFilter{}); len(gs) != 0 {
			t.Fatalf("grants survived app deletion: %d", len(gs))
		}
		if _, err := q.GetAppByHost(ctx, R, "jellyfin.home.example"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("host survived app deletion: %v", err)
		}
	})
}

func TestZonesAndServiceAccounts(t *testing.T) {
	forEachDB(t, func(t *testing.T, s *Store) {
		q := s.Q()
		z := NetworkZone{RealmID: R, Slug: "tailnet", Name: "Tailnet", CIDRs: []string{"100.64.0.0/10"}}
		if err := q.CreateZone(ctx, &z); err != nil {
			t.Fatal(err)
		}
		z.CIDRs = append(z.CIDRs, "fd7a:115c:a1e0::/48")
		if err := q.UpdateZone(ctx, &z); err != nil {
			t.Fatal(err)
		}
		zs, _ := q.ListZones(ctx, R)
		if len(zs) != 1 || len(zs[0].CIDRs) != 2 {
			t.Fatalf("zones %+v", zs)
		}
		sa := ServiceAccount{RealmID: R, Slug: "ci", Name: "CI"}
		if err := q.CreateServiceAccount(ctx, &sa); err != nil {
			t.Fatal(err)
		}
		if got, err := q.GetServiceAccountBySlug(ctx, R, "ci"); err != nil || got.ID != sa.ID {
			t.Fatal(err)
		}
	})
}

func TestTxRollback(t *testing.T) {
	forEachDB(t, func(t *testing.T, s *Store) {
		boom := errors.New("boom")
		err := s.Tx(ctx, func(q *Queries) error {
			newUser(t, q, "ghost")
			if err := q.AppendAudit(ctx, &AuditEvent{RealmID: R, Actor: "system", Action: "user.created"}); err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("got %v", err)
		}
		if _, err := s.Q().GetUserByUsernameKey(ctx, R, "ghost"); !errors.Is(err, ErrNotFound) {
			t.Fatal("user survived rollback")
		}
		if evs, _ := s.Q().ListAudit(ctx, R, AuditFilter{}); len(evs) != 0 {
			t.Fatal("audit event survived rollback")
		}
	})
}

func TestAuditChain(t *testing.T) {
	forEachDB(t, func(t *testing.T, s *Store) {
		if err := s.Q().AppendAudit(ctx, &AuditEvent{RealmID: R, Actor: "x", Action: "y"}); !errors.Is(err, ErrNeedTx) {
			t.Fatalf("append outside tx: %v", err)
		}
		for i := range 5 {
			err := s.Tx(ctx, func(q *Queries) error {
				return q.AppendAudit(ctx, &AuditEvent{RealmID: R, Actor: "user:sachin", Action: "grant.created",
					TargetType: "grant", TargetID: NewID(), Data: map[string]any{"n": i, "roles": []string{"viewer"}, "note": "<b>&</b>"}})
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		n, err := s.Q().VerifyAudit(ctx)
		if err != nil || n != 5 {
			t.Fatalf("verify: n=%d err=%v", n, err)
		}
		// tamper with content
		if _, err := s.db.Exec(`UPDATE audit_events SET actor='user:mallory' WHERE seq=3`); err != nil {
			t.Fatal(err)
		}
		var br *AuditBreak
		if _, err := s.Q().VerifyAudit(ctx); !errors.As(err, &br) || br.Seq != 3 {
			t.Fatalf("tampering not detected: %v", err)
		}
		if _, err := s.db.Exec(`UPDATE audit_events SET actor='user:sachin' WHERE seq=3`); err != nil {
			t.Fatal(err)
		}
		// remove an event from the middle
		if _, err := s.db.Exec(`DELETE FROM audit_events WHERE seq=2`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Q().VerifyAudit(ctx); !errors.As(err, &br) || br.Seq != 3 {
			t.Fatalf("deletion not detected: %v", err)
		}
		evs, _ := s.Q().ListAudit(ctx, R, AuditFilter{Action: "grant.created", Limit: 2})
		if len(evs) != 2 || evs[0].Seq < evs[1].Seq {
			t.Fatalf("list newest-first: %+v", evs)
		}
	})
}

func TestOutbox(t *testing.T) {
	forEachDB(t, func(t *testing.T, s *Store) {
		now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		s.SetClock(func() time.Time { return now })
		if err := s.Q().Enqueue(ctx, &OutboxEvent{RealmID: R, Topic: "x"}); !errors.Is(err, ErrNeedTx) {
			t.Fatalf("enqueue outside tx: %v", err)
		}
		err := s.Tx(ctx, func(q *Queries) error {
			for _, key := range []string{"k1", "k1", "k2"} { // k1 twice: idempotent
				if err := q.Enqueue(ctx, &OutboxEvent{RealmID: R, Topic: "user.created", IdempotencyKey: ptr(key), Payload: map[string]any{"k": key}}); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		due, err := s.Q().ClaimDue(ctx, 10)
		if err != nil || len(due) != 2 {
			t.Fatalf("due %d %v", len(due), err)
		}
		if err := s.Q().MarkDone(ctx, due[0].ID); err != nil {
			t.Fatal(err)
		}
		if err := s.Q().MarkFailed(ctx, due[1].ID, "timeout", now.Add(time.Minute), false); err != nil {
			t.Fatal(err)
		}
		if due, _ := s.Q().ClaimDue(ctx, 10); len(due) != 0 {
			t.Fatalf("retry scheduled in the future must not be due yet: %d", len(due))
		}
		now = now.Add(2 * time.Minute)
		due, _ = s.Q().ClaimDue(ctx, 10)
		if len(due) != 1 || due[0].Attempts != 1 || due[0].LastError != "timeout" {
			t.Fatalf("retry: %+v", due)
		}
		err = s.Tx(ctx, func(q *Queries) error { // Postgres path: FOR UPDATE SKIP LOCKED
			d, err := q.ClaimDue(ctx, 10)
			if err != nil || len(d) != 1 {
				t.Fatalf("claim in tx: %d %v", len(d), err)
			}
			return q.MarkFailed(ctx, d[0].ID, "gave up", now, true)
		})
		if err != nil {
			t.Fatal(err)
		}
		if due, _ := s.Q().ClaimDue(ctx, 10); len(due) != 0 {
			t.Fatal("dead event still due")
		}
	})
}

func TestAuditChainConcurrentWriters(t *testing.T) {
	forEachDB(t, func(t *testing.T, s *Store) {
		const writers = 20
		errs := make(chan error, writers)
		for i := range writers {
			go func() {
				errs <- s.Tx(ctx, func(q *Queries) error {
					return q.AppendAudit(ctx, &AuditEvent{RealmID: R, Actor: "system", Action: "test.concurrent", Data: map[string]any{"i": i}})
				})
			}()
		}
		for range writers {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		if n, err := s.Q().VerifyAudit(ctx); err != nil || n != writers {
			t.Fatalf("chain under concurrency: n=%d err=%v", n, err)
		}
	})
}

// Several processes migrating a fresh database at once (the server starting
// while `latch admin create-owner` runs) must not race on CREATE TABLE.
func TestConcurrentMigrations(t *testing.T) {
	dsn := os.Getenv("LATCH_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("needs LATCH_TEST_POSTGRES_DSN")
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "m_" + hex.EncodeToString(b)
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE") }()
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	const n = 16
	errs := make(chan error, n)
	for range n {
		go func() {
			s, err := Open(ctx, dsn+sep+"search_path="+schema)
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = s.Close() }()
			errs <- s.Migrate(ctx)
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent migrate: %v", err)
		}
	}
}

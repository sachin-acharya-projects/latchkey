package core

import (
	"bytes"
	"testing"
	"time"

	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
)

func TestKeysPersistAndRotate(t *testing.T) {
	e := setup(t)
	box, _ := lkcrypto.NewBox(bytes.Repeat([]byte{7}, 32))
	k, err := NewKeys(ctx, e.st, e.svc, box, lkcrypto.RotationPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	first := k.Active()
	if first == nil || len(k.Published()) != 2 {
		t.Fatalf("expected active + next, got %d published", len(k.Published()))
	}
	// A restart loads the same keys from the database (no new ones).
	k2, err := NewKeys(ctx, e.st, e.svc, box, lkcrypto.RotationPolicy{})
	if err != nil || k2.Active().KID != first.KID || len(k2.Published()) != 2 {
		t.Fatalf("reload: %v", err)
	}
	// 31 days later: rotated, old key still published for verification.
	if err := k2.Rotate(ctx, time.Now().Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if k2.Active().KID == first.KID || k2.Find(first.KID) == nil || k2.Find(first.KID).State != lkcrypto.StateRetired {
		t.Fatal("rotation should retire the first key and keep it published")
	}
	// Private keys are stored encrypted: a different master key cannot load them.
	other, _ := lkcrypto.NewBox(bytes.Repeat([]byte{8}, 32))
	if _, err := NewKeys(ctx, e.st, e.svc, other, lkcrypto.RotationPolicy{}); err == nil {
		t.Fatal("keys must not load with the wrong master key")
	}
	rows, _ := e.st.Q().ListSigningKeys(ctx, e.svc.realm)
	for _, r := range rows {
		if bytes.Contains(r.PrivateEnc, []byte("PRIVATE")) || len(r.PrivateEnc) < 50 {
			t.Fatal("private key not encrypted")
		}
	}
}

func TestEnsureBuiltinsIsQuietWhenUnchanged(t *testing.T) {
	e := setup(t)
	if err := e.svc.EnsureBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	before, _ := e.st.Q().LatestAuditSeq(ctx)
	if err := e.svc.EnsureBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	if after, _ := e.st.Q().LatestAuditSeq(ctx); after != before {
		t.Fatalf("a restart with unchanged built-in roles wrote %d audit events", after-before)
	}
}

// A grant made by another process (here: a second Service on the same
// database, like the CLI) must be seen by IsAdmin at once.
func TestIsAdminSeesChangesFromOtherProcesses(t *testing.T) {
	e := setup(t)
	if err := e.svc.EnsureBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	cli := New(e.st, e.svc.realm, nil) // no reload hook: like a separate process
	u, _, err := cli.CreateOwner(ctx, Actor{ID: "cli"}, "sachin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if admin, err := e.dec.IsAdmin(ctx, u.ID); err != nil || !admin {
		t.Fatalf("owner created by another process must count as admin immediately: %v %v", admin, err)
	}
}

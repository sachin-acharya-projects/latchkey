package crypto

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"testing"
	"time"
)

// apply mimics the caller persisting a plan.
func apply(keys []*SigningKey, p Plan) []*SigningKey {
	out := []*SigningKey{}
	for _, k := range keys {
		del := false
		for _, d := range p.Delete {
			del = del || d == k.KID
		}
		if !del {
			out = append(out, k)
		}
	}
	return append(out, p.Create...)
}

func count(keys []*SigningKey, state string) int {
	n := 0
	for _, k := range keys {
		if k.State == state {
			n++
		}
	}
	return n
}

func TestRotationLifecycle(t *testing.T) {
	day := 24 * time.Hour
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	pol := RotationPolicy{}

	// First start: one active and one published next key.
	p, err := Rotate(nil, t0, pol)
	if err != nil {
		t.Fatal(err)
	}
	keys := apply(nil, p)
	if count(keys, StateActive) != 1 || count(keys, StateNext) != 1 {
		t.Fatalf("first start: %d active, %d next", count(keys, StateActive), count(keys, StateNext))
	}
	firstActive := keys[0].KID

	// Day 10: healthy, nothing to do.
	if p, _ = Rotate(keys, t0.Add(10*day), pol); !p.Empty() {
		t.Fatalf("day 10 should be a no-op: %+v", p)
	}

	// Day 30: rotate. Old active retires, next activates, a new next appears.
	p, _ = Rotate(keys, t0.Add(30*day), pol)
	keys = apply(keys, p)
	if count(keys, StateActive) != 1 || count(keys, StateNext) != 1 || count(keys, StateRetired) != 1 {
		t.Fatalf("after rotation: %d active %d next %d retired", count(keys, StateActive), count(keys, StateNext), count(keys, StateRetired))
	}
	for _, k := range keys {
		if k.KID == firstActive && k.State != StateRetired {
			t.Fatal("old key must be retired")
		}
	}

	// Retired key stays published for MaxTokenTTL, then is deleted.
	if p, _ = Rotate(keys, t0.Add(30*day+time.Hour), pol); len(p.Delete) != 0 {
		t.Fatal("retired key removed too early")
	}
	p, _ = Rotate(keys, t0.Add(31*day+time.Hour), pol)
	keys = apply(keys, p)
	if len(p.Delete) != 1 || count(keys, StateRetired) != 0 {
		t.Fatalf("retired key should be deleted: %+v", p)
	}

	// A next key that was published too recently is not promoted yet.
	fresh := []*SigningKey{
		{KID: "a", State: StateActive, ActivatedAt: ptrT(t0.Add(-40 * day)), CreatedAt: t0.Add(-40 * day)},
		{KID: "n", State: StateNext, CreatedAt: t0.Add(-2 * day)},
	}
	if p, _ = Rotate(fresh, t0, pol); !p.Empty() {
		t.Fatalf("next key published 2 days ago must wait for the 7-day pre-publish: %+v", p)
	}
}

func TestRotationRepairsBadState(t *testing.T) {
	now := time.Now()
	two := []*SigningKey{
		{KID: "old", State: StateActive, ActivatedAt: ptrT(now.Add(-48 * time.Hour))},
		{KID: "new", State: StateActive, ActivatedAt: ptrT(now.Add(-time.Hour))},
		{KID: "n", State: StateNext, CreatedAt: now},
	}
	p, _ := Rotate(two, now, RotationPolicy{})
	if len(p.Changed) != 1 || p.Changed[0].KID != "old" || p.Changed[0].State != StateRetired {
		t.Fatalf("extra active key should be retired: %+v", p.Changed)
	}
	onlyNext := []*SigningKey{{KID: "n", State: StateNext, CreatedAt: now}}
	p, _ = Rotate(onlyNext, now, RotationPolicy{})
	if onlyNext[0].State != StateActive || len(p.Create) != 1 {
		t.Fatalf("lost active key: next should activate and a new next be created: %+v", p)
	}
}

func TestKeysSignAndExport(t *testing.T) {
	for _, alg := range []string{ES256, RS256} {
		k, err := GenerateKey(alg, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		der, _ := k.MarshalPrivate()
		back, err := ParsePrivate(der)
		if err != nil {
			t.Fatal(err)
		}
		j := k.PublicJWK()
		if j.Kid != k.KID || j.Alg != alg || j.Use != "sig" || (alg == ES256 && (j.X == "" || j.Y == "")) || (alg == RS256 && j.N == "") {
			t.Fatalf("jwk %+v", j)
		}
		if again, _ := thumbprint(back.Public()); again != k.KID {
			t.Fatal("kid must be the stable thumbprint")
		}
		if alg == ES256 {
			sum := sha256.Sum256([]byte("msg"))
			sig, _ := ecdsa.SignASN1(nil, k.Private.(*ecdsa.PrivateKey), sum[:])
			if !ecdsa.VerifyASN1(back.Public().(*ecdsa.PublicKey), sum[:], sig) {
				t.Fatal("round-tripped key does not verify")
			}
		}
	}
}

func ptrT(t time.Time) *time.Time { return &t }

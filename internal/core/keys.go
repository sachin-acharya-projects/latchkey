package core

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Keys manages the realm's token signing keys: it rotates them on schedule
// and serves the current ring from memory.
type Keys struct {
	st     *store.Store
	svc    *Service
	box    *lkcrypto.Box
	policy lkcrypto.RotationPolicy
	ring   atomic.Pointer[[]*lkcrypto.SigningKey]
}

// NewKeys loads the ring, creating or rotating keys as needed.
func NewKeys(ctx context.Context, st *store.Store, svc *Service, box *lkcrypto.Box, pol lkcrypto.RotationPolicy) (*Keys, error) {
	k := &Keys{st: st, svc: svc, box: box, policy: pol}
	if err := k.Rotate(ctx, time.Now()); err != nil {
		return nil, err
	}
	return k, nil
}

func keyContext(kid string) string { return "signing_key:" + kid }

// Rotate brings the ring to a healthy state at now (safe to call often) and
// reloads it into memory.
func (k *Keys) Rotate(ctx context.Context, now time.Time) error {
	var ring []*lkcrypto.SigningKey
	var changed bool
	err := k.st.Tx(ctx, func(q *store.Queries) error {
		if err := q.LockSigningKeys(ctx); err != nil {
			return err
		}
		rows, err := q.ListSigningKeys(ctx, k.svc.realm)
		if err != nil {
			return err
		}
		keys := make([]*lkcrypto.SigningKey, 0, len(rows))
		for _, r := range rows {
			der, err := k.box.Open(r.PrivateEnc, keyContext(r.KID))
			if err != nil {
				return fmt.Errorf("signing key %s: %w (was the master key changed without keeping the old one?)", r.KID, err)
			}
			priv, err := lkcrypto.ParsePrivate(der)
			if err != nil {
				return fmt.Errorf("signing key %s: %w", r.KID, err)
			}
			keys = append(keys, &lkcrypto.SigningKey{KID: r.KID, Alg: r.Alg, State: r.State, Private: priv,
				CreatedAt: r.CreatedAt, ActivatedAt: r.ActivatedAt, RetireAfter: r.RetireAfter})
		}
		plan, err := lkcrypto.Rotate(keys, now, k.policy)
		if err != nil {
			return err
		}
		changed = !plan.Empty()
		for _, c := range plan.Changed {
			if err := q.UpdateSigningKeyState(ctx, c.KID, c.State, c.ActivatedAt, c.RetireAfter); err != nil {
				return err
			}
		}
		for _, n := range plan.Create {
			der, err := n.MarshalPrivate()
			if err != nil {
				return err
			}
			if err := q.InsertSigningKey(ctx, store.SigningKeyRow{KID: n.KID, RealmID: k.svc.realm, Alg: n.Alg, State: n.State,
				PrivateEnc: k.box.Seal(der, keyContext(n.KID)), CreatedAt: n.CreatedAt, ActivatedAt: n.ActivatedAt}); err != nil {
				return err
			}
			keys = append(keys, n)
		}
		for _, kid := range plan.Delete {
			if err := q.DeleteSigningKey(ctx, kid); err != nil {
				return err
			}
		}
		for _, x := range keys {
			deleted := false
			for _, d := range plan.Delete {
				deleted = deleted || d == x.KID
			}
			if !deleted {
				ring = append(ring, x)
			}
		}
		if changed {
			var states []string
			for _, x := range ring {
				states = append(states, x.KID[:8]+"="+x.State)
			}
			return q.AppendAudit(ctx, &store.AuditEvent{RealmID: k.svc.realm, Actor: "system", Action: "keys.rotated",
				TargetType: "signing_keys", Data: map[string]any{"keys": states}})
		}
		return nil
	})
	if err != nil {
		return err
	}
	k.ring.Store(&ring)
	return nil
}

// Active returns the key that signs new tokens.
func (k *Keys) Active() *lkcrypto.SigningKey {
	for _, x := range *k.ring.Load() {
		if x.State == lkcrypto.StateActive {
			return x
		}
	}
	return nil
}

// Published returns the public keys for JWKS (next, active and retired).
func (k *Keys) Published() []lkcrypto.JWK {
	var out []lkcrypto.JWK
	for _, x := range *k.ring.Load() {
		out = append(out, x.PublicJWK())
	}
	return out
}

// Find returns a published key by kid (to verify tokens Latchkey issued).
func (k *Keys) Find(kid string) *lkcrypto.SigningKey {
	for _, x := range *k.ring.Load() {
		if x.KID == kid {
			return x
		}
	}
	return nil
}

// Run checks rotation hourly until ctx ends.
func (k *Keys) Run(ctx context.Context, onErr func(error)) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if err := k.Rotate(ctx, now); err != nil {
				onErr(err)
			}
		}
	}
}

// All returns every key of the ring (next, active, retired).
func (k *Keys) All() []*lkcrypto.SigningKey { return *k.ring.Load() }

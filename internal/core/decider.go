package core

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core/access"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Decider answers "may this user do X?" with everything filled in: account
// status, effective groups and network zones. Every enforcement point
// (forward-auth, OIDC, LDAP, admin API) uses it.
type Decider struct {
	svc    *Service
	src    *access.Source
	engine *authz.Engine
	zones  atomic.Pointer[ZoneResolver]
	// OnReloadError is called when a reload fails; the previous policy set
	// stays active. Defaults to doing nothing; serve wires it to the logger.
	OnReloadError func(error)
}

// NewDecider loads policies and zones for the service's realm.
func NewDecider(ctx context.Context, st *store.Store, svc *Service) (*Decider, error) {
	src, err := access.NewSource(ctx, st, svc.realm)
	if err != nil {
		return nil, err
	}
	d := &Decider{svc: svc, src: src, engine: authz.NewEngine(src, nil), OnReloadError: func(error) {}}
	if err := d.reloadZones(ctx); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Decider) reloadZones(ctx context.Context) error {
	zs, err := d.svc.ListZones(ctx)
	if err != nil {
		return err
	}
	d.zones.Store(NewZoneResolver(zs))
	return nil
}

// Reload re-reads policies, grants and zones. Pass it to core.New as the
// access-change hook so changes apply immediately.
func (d *Decider) Reload(ctx context.Context) {
	if err := errors.Join(d.src.Reload(ctx), d.reloadZones(ctx)); err != nil {
		d.OnReloadError(err)
	}
}

// Engine exposes the underlying engine (simulator, explain tooling).
func (d *Decider) Engine() *authz.Engine { return d.engine }

// Zones resolves network zones for an address.
func (d *Decider) Zones() *ZoneResolver { return d.zones.Load() }

// DecideUser authorizes a stored user. Disabled, locked, invited or unknown
// users are denied before any policy is evaluated.
func (d *Decider) DecideUser(ctx context.Context, userID, action, resource string, c authz.Context) (authz.Decision, error) {
	subj := authz.Subject{Type: "user", ID: userID}
	req := authz.Request{Subject: subj, Action: action, Resource: resource, Context: c}
	u, err := d.svc.GetUser(ctx, userID)
	if errors.Is(err, store.ErrNotFound) || err == nil && u.Status != "active" {
		return authz.Decision{Reason: authz.ReasonSubjectInactive, Request: req}, nil
	}
	if err != nil {
		return authz.Decision{}, fmt.Errorf("load user: %w", err)
	}
	if req.Subject.Groups, err = d.svc.EffectiveGroups(ctx, userID); err != nil {
		return authz.Decision{}, fmt.Errorf("load groups: %w", err)
	}
	if req.Context.Zones == nil && req.Context.IP.IsValid() {
		req.Context.Zones = d.zones.Load().Resolve(req.Context.IP)
	}
	return d.engine.Decide(req), nil
}

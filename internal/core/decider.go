package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core/access"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// subjectTTL bounds how long a principal's status and groups are cached.
// Changes made through Latchkey clear the cache at once; the TTL only
// covers expiring memberships and edits made directly in the database.
const subjectTTL = 30 * time.Second

type subjectInfo struct {
	active bool
	groups []string
	at     time.Time
}

// Decider answers "may this principal do X?" with everything filled in:
// account status, effective groups and network zones. Every enforcement
// point (forward-auth, OIDC, LDAP, admin API) uses it.
type Decider struct {
	svc    *Service
	src    *access.Source
	engine *authz.Engine
	zones  atomic.Pointer[ZoneResolver]

	mu       sync.Mutex
	subjects map[string]subjectInfo
	seen     atomic.Int64 // newest audit sequence reflected in the loaded state

	// OnReloadError is called when a reload fails; the previous policy set
	// stays active. serve wires it to the logger.
	OnReloadError func(error)
}

// NewDecider loads policies and zones for the service's realm.
func NewDecider(ctx context.Context, st *store.Store, svc *Service) (*Decider, error) {
	src, err := access.NewSource(ctx, st, svc.realm)
	if err != nil {
		return nil, err
	}
	d := &Decider{svc: svc, src: src, engine: authz.NewEngine(src, nil), subjects: map[string]subjectInfo{}, OnReloadError: func(error) {}}
	if err := d.reloadZones(ctx); err != nil {
		return nil, err
	}
	if seq, err := d.svc.st.Q().LatestAuditSeq(ctx); err == nil {
		d.seen.Store(seq)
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

// Reload re-reads policies, grants and zones and clears cached principals.
// Pass it to core.New as the access-change hook.
func (d *Decider) Reload(ctx context.Context) {
	if seq, err := d.svc.st.Q().LatestAuditSeq(ctx); err == nil {
		d.seen.Store(seq) // read first: changes after this are picked up next time
	}
	d.mu.Lock()
	clear(d.subjects)
	d.mu.Unlock()
	if err := errors.Join(d.src.Reload(ctx), d.reloadZones(ctx)); err != nil {
		d.OnReloadError(err)
	}
}

// Refresh reloads if anything changed since the last load, including
// changes made by another process (the CLI, a second instance). Call it
// before security decisions that must not use stale state.
func (d *Decider) Refresh(ctx context.Context) {
	if seq, err := d.svc.st.Q().LatestAuditSeq(ctx); err == nil && seq != d.seen.Load() {
		d.Reload(ctx)
	}
}

// Engine exposes the underlying engine.
func (d *Decider) Engine() *authz.Engine { return d.engine }

// Zones resolves network zones for an address.
func (d *Decider) Zones() *ZoneResolver { return d.zones.Load() }

func (d *Decider) subject(ctx context.Context, principal string) (subjectInfo, error) {
	d.mu.Lock()
	info, ok := d.subjects[principal]
	d.mu.Unlock()
	if ok && time.Since(info.at) < subjectTTL {
		return info, nil
	}
	typ, id, _ := strings.Cut(principal, ":")
	info = subjectInfo{at: time.Now()}
	switch typ {
	case "user":
		u, err := d.svc.GetUser(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return info, fmt.Errorf("load user: %w", err)
		}
		if err == nil && u.Status == "active" {
			info.active = true
			if info.groups, err = d.svc.EffectiveGroups(ctx, id); err != nil {
				return info, fmt.Errorf("load groups: %w", err)
			}
		}
	case "sa":
		sa, err := d.svc.st.Q().GetServiceAccountBySlug(ctx, d.svc.realm, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return info, fmt.Errorf("load service account: %w", err)
		}
		info.active = err == nil && !sa.Disabled
	}
	d.mu.Lock()
	d.subjects[principal] = info
	d.mu.Unlock()
	return info, nil
}

// Decide authorizes a principal ("user:<id>" or "sa:<slug>"). Disabled,
// locked, invited or unknown principals are denied before any policy is
// evaluated.
func (d *Decider) Decide(ctx context.Context, principal, action, resource string, c authz.Context) (authz.Decision, error) {
	typ, id, _ := strings.Cut(principal, ":")
	req := authz.Request{Subject: authz.Subject{Type: typ, ID: id}, Action: action, Resource: resource, Context: c}
	info, err := d.subject(ctx, principal)
	if err != nil {
		return authz.Decision{}, err
	}
	if !info.active {
		return authz.Decision{Reason: authz.ReasonSubjectInactive, Request: req}, nil
	}
	req.Subject.Groups = info.groups
	if req.Context.Zones == nil && req.Context.IP.IsValid() {
		req.Context.Zones = d.zones.Load().Resolve(req.Context.IP)
	}
	return d.engine.Decide(req), nil
}

// DecideUser is Decide for "user:<id>".
func (d *Decider) DecideUser(ctx context.Context, userID, action, resource string, c authz.Context) (authz.Decision, error) {
	return d.Decide(ctx, "user:"+userID, action, resource, c)
}

// RolesFor returns the app roles a principal fully holds in context c
// (used for Remote-Groups/claims and to detect administrators).
func (d *Decider) RolesFor(ctx context.Context, principal, appSlug string, c authz.Context) ([]string, error) {
	app, err := d.svc.GetApp(ctx, appSlug)
	if err != nil {
		return nil, err
	}
	rows, err := d.svc.AppRoles(ctx, app.ID)
	if err != nil {
		return nil, err
	}
	info, err := d.subject(ctx, principal)
	if err != nil || !info.active {
		return nil, err
	}
	typ, id, _ := strings.Cut(principal, ":")
	if c.Zones == nil && c.IP.IsValid() {
		c.Zones = d.zones.Load().Resolve(c.IP)
	}
	return d.engine.RolesFor(authz.Subject{Type: typ, ID: id, Groups: info.groups}, appSlug, access.RolesOf(rows), c), nil
}

// IsAdmin reports whether the user holds any role on Latchkey's own app.
// Such users must use MFA (ADR-0016).
func (d *Decider) IsAdmin(ctx context.Context, userID string) (bool, error) {
	d.Refresh(ctx) // fail closed on fresh changes: a new admin must not skip MFA

	now := time.Now()
	// Best case (every zone, strongest sign-in): anyone who could ever act
	// as an admin counts as one.
	roles, err := d.RolesFor(ctx, "user:"+userID, AdminApp, authz.Context{Authenticated: true, AMR: []string{"pwd", "otp", "mfa", "swk"},
		ACR: "gold", AuthTime: now, Now: now, Zones: append(d.zones.Load().Slugs(), ZoneInternet)})
	if errors.Is(err, store.ErrNotFound) {
		return false, nil // admin app not created yet: nobody is an admin
	}
	return len(roles) > 0, err
}

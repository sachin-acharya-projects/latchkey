// Package access connects stored policies and grants to the authz engine.
package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// LoadPolicies reads every stored policy and grant of a realm and returns the
// policy set the engine evaluates (stored policies + compiled grants).
//
// It fails if any policy or grant is invalid rather than skipping it:
// silently dropping a deny would widen access.
func LoadPolicies(ctx context.Context, q *store.Queries, realm string) ([]authz.Policy, error) {
	rows, err := q.ListPolicies(ctx, realm)
	if err != nil {
		return nil, err
	}
	var errs []error
	out := make([]authz.Policy, 0, len(rows))
	for _, r := range rows {
		p, err := PolicyFromRow(r)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, p)
	}
	roles, err := q.AllAppRoles(ctx, realm)
	if err != nil {
		return nil, err
	}
	grants, err := q.ListGrants(ctx, realm, store.GrantFilter{})
	if err != nil {
		return nil, err
	}
	for _, g := range grants {
		p, err := authz.CompileGrant(GrantFromRow(g), RolesOf(roles[g.AppSlug]))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, p)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return out, nil
}

// PolicyFromRow converts and validates a stored policy.
func PolicyFromRow(r store.PolicyRow) (authz.Policy, error) {
	raw, err := json.Marshal(r.Statements)
	if err != nil {
		return authz.Policy{}, err
	}
	var stmts []authz.Statement
	if err := json.Unmarshal(raw, &stmts); err != nil {
		return authz.Policy{}, fmt.Errorf("policy %s: statements: %w", r.ID, err)
	}
	p := authz.Policy{ID: r.ID, Name: r.Name, Kind: authz.Kind(r.Kind), AttachedTo: r.AttachedTo, Source: r.Source, Statements: stmts}
	return p, authz.Validate(p)
}

// GrantFromRow converts a stored grant.
func GrantFromRow(g store.GrantRow) authz.Grant {
	return authz.Grant{ID: g.ID, Principal: g.Principal, App: g.AppSlug, Roles: g.Roles,
		Effect: authz.Effect(g.Effect), Conditions: g.Conditions, ExpiresAt: g.ExpiresAt}
}

// RolesOf converts stored roles to the engine's role catalog.
func RolesOf(rs []store.AppRole) authz.AppRoles {
	out := authz.AppRoles{}
	for _, r := range rs {
		out[r.Slug] = r.Actions
	}
	return out
}

// Source is a database-backed authz.Source. It serves the last successfully
// loaded policy set; Reload swaps in a new one atomically. A failed reload
// keeps the previous set and reports the error.
type Source struct {
	st    *store.Store
	realm string
	mem   atomic.Pointer[authz.MemorySource]
	// LoadedAt is when the current set was loaded.
	loadedAt atomic.Pointer[time.Time]
}

// NewSource loads the realm's policies once; it fails if that first load fails.
func NewSource(ctx context.Context, st *store.Store, realm string) (*Source, error) {
	s := &Source{st: st, realm: realm}
	if err := s.Reload(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload re-reads policies and grants from the database.
func (s *Source) Reload(ctx context.Context) error {
	ps, err := LoadPolicies(ctx, s.st.Q(), s.realm)
	if err != nil {
		return fmt.Errorf("reload policies (keeping previous set): %w", err)
	}
	m, err := authz.NewMemorySource(ps...)
	if err != nil {
		return fmt.Errorf("reload policies (keeping previous set): %w", err)
	}
	s.mem.Store(m)
	now := time.Now()
	s.loadedAt.Store(&now)
	return nil
}

// LoadedAt reports when the current policy set was loaded.
func (s *Source) LoadedAt() time.Time { return *s.loadedAt.Load() }

// Identity implements authz.Source.
func (s *Source) Identity(p []string) []*authz.CompiledPolicy { return s.mem.Load().Identity(p) }

// Boundaries implements authz.Source.
func (s *Source) Boundaries(p string) []*authz.CompiledPolicy { return s.mem.Load().Boundaries(p) }

// Resource implements authz.Source.
func (s *Source) Resource(app string) []*authz.CompiledPolicy { return s.mem.Load().Resource(app) }

// Guardrails implements authz.Source.
func (s *Source) Guardrails() []*authz.CompiledPolicy { return s.mem.Load().Guardrails() }

package core

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core/access"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// ProposedChange is a set of grant/policy edits to preview without saving.
type ProposedChange struct {
	AddGrants       []NewGrant
	RemoveGrantIDs  []string
	PutPolicies     []authz.Policy // ID set = replace that policy; empty ID = new
	RemovePolicyIDs []string
	// Context is the situation to evaluate in. The default is a best case
	// (fresh passkey sign-in from every configured zone), so the preview
	// shows the most access anyone could get.
	Context *authz.Context
}

// AccessChange is one user × app whose roles differ.
type AccessChange struct {
	UserID   string   `json:"user_id"`
	Username string   `json:"username"`
	App      string   `json:"app"`
	Before   []string `json:"before"` // roles; "(access)" = may use the app but holds no full role
	After    []string `json:"after"`
}

// SimulationResult summarizes the effect of a proposed change.
type SimulationResult struct {
	Changes []AccessChange `json:"changes"`
	Gained  int            `json:"gained"` // user×app pairs that go from no access to some access
	Lost    int            `json:"lost"`   // pairs that go from some access to none
}

// Simulate evaluates every active user against every app before and after
// the proposed change and reports the differences. Nothing is saved.
func (s *Service) Simulate(ctx context.Context, ch ProposedChange) (SimulationResult, error) {
	q := s.st.Q()
	before, err := access.LoadPolicies(ctx, q, s.realm)
	if err != nil {
		return SimulationResult{}, err
	}
	roleRows, err := q.AllAppRoles(ctx, s.realm)
	if err != nil {
		return SimulationResult{}, err
	}
	after := slices.Clone(before)
	after = slices.DeleteFunc(after, func(p authz.Policy) bool {
		return slices.Contains(ch.RemoveGrantIDs, trimPrefix(p.ID, "grant:")) && p.Source == "grant" ||
			slices.Contains(ch.RemovePolicyIDs, p.ID)
	})
	var c checker
	for i, g := range ch.AddGrants {
		p, err := authz.CompileGrant(authz.Grant{ID: fmt.Sprintf("proposed-%d", i), Principal: g.Principal, App: g.App, Roles: g.Roles,
			Effect: map[bool]authz.Effect{true: authz.Deny, false: authz.Allow}[g.Deny], Conditions: normalizeConditions(g.Conditions), ExpiresAt: g.ExpiresAt},
			access.RolesOf(roleRows[g.App]))
		if err != nil {
			c.add("add_grants["+itoa(i)+"]", "%s", err.Error())
			continue
		}
		after = append(after, p)
	}
	for i, p := range ch.PutPolicies {
		if p.ID == "" {
			p.ID = fmt.Sprintf("proposed-policy-%d", i)
		}
		if err := authz.Validate(p); err != nil {
			c.add("put_policies["+itoa(i)+"]", "%s", err.Error())
			continue
		}
		after = slices.DeleteFunc(after, func(x authz.Policy) bool { return x.ID == p.ID })
		after = append(after, p)
	}
	if err := c.err(); err != nil {
		return SimulationResult{}, err
	}

	srcBefore, err := authz.NewMemorySource(before...)
	if err != nil {
		return SimulationResult{}, err
	}
	srcAfter, err := authz.NewMemorySource(after...)
	if err != nil {
		return SimulationResult{}, err
	}
	engBefore, engAfter := authz.NewEngine(srcBefore, nil), authz.NewEngine(srcAfter, nil)

	evalCtx, err := s.simulationContext(ctx, ch.Context)
	if err != nil {
		return SimulationResult{}, err
	}
	users, err := s.allActiveUsers(ctx)
	if err != nil {
		return SimulationResult{}, err
	}
	apps, err := q.ListApps(ctx, s.realm)
	if err != nil {
		return SimulationResult{}, err
	}
	var res SimulationResult
	for _, u := range users {
		groups, err := q.EffectiveGroupSlugs(ctx, s.realm, u.ID)
		if err != nil {
			return SimulationResult{}, err
		}
		subj := authz.Subject{Type: "user", ID: u.ID, Groups: groups}
		for _, app := range apps {
			roles := access.RolesOf(roleRows[app.Slug])
			b := effectiveRoles(engBefore, subj, app.Slug, roles, evalCtx)
			a := effectiveRoles(engAfter, subj, app.Slug, roles, evalCtx)
			if slices.Equal(a, b) {
				continue
			}
			res.Changes = append(res.Changes, AccessChange{UserID: u.ID, Username: u.Username, App: app.Slug, Before: b, After: a})
			switch {
			case len(b) == 0:
				res.Gained++
			case len(a) == 0:
				res.Lost++
			}
		}
	}
	return res, nil
}

func trimPrefix(s, p string) string {
	if len(s) >= len(p) && s[:len(p)] == p {
		return s[len(p):]
	}
	return s
}

func effectiveRoles(e *authz.Engine, subj authz.Subject, app string, roles authz.AppRoles, c authz.Context) []string {
	out := e.RolesFor(subj, app, roles, c)
	if len(out) == 0 && e.Decide(authz.Request{Subject: subj, Action: app + ":access", Resource: "lk:" + app, Context: c}).Allowed {
		out = []string{"(access)"}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func (s *Service) simulationContext(ctx context.Context, given *authz.Context) (authz.Context, error) {
	if given != nil {
		return *given, nil
	}
	zs, err := s.ListZones(ctx)
	if err != nil {
		return authz.Context{}, err
	}
	zones := []string{ZoneInternet}
	for _, z := range zs {
		zones = append(zones, z.Slug)
	}
	now := time.Now()
	return authz.Context{Zones: zones, Authenticated: true, AMR: []string{"swk", "mfa"}, ACR: "gold", AuthTime: now, Now: now}, nil
}

func (s *Service) allActiveUsers(ctx context.Context) ([]User, error) {
	var out []User
	after := ""
	for {
		page, err := s.st.Q().ListUsers(ctx, s.realm, store.UserFilter{Status: "active", After: after, Limit: 500})
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < 500 {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

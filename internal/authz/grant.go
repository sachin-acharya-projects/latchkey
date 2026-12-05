package authz

import (
	"fmt"
	"slices"
	"time"
)

// Grant is the simple-mode form of access: principal → app → roles.
type Grant struct {
	ID         string         `json:"id" yaml:"id"`
	Principal  string         `json:"principal" yaml:"principal"` // user:<id> | group:<slug> | sa:<slug> | role:<slug>
	App        string         `json:"app" yaml:"app"`
	Roles      []string       `json:"roles,omitempty" yaml:"roles,omitempty"`
	Effect     Effect         `json:"effect,omitempty" yaml:"effect,omitempty"` // default allow
	Conditions map[string]any `json:"conditions,omitempty" yaml:"conditions,omitempty"`
	ExpiresAt  *time.Time     `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
}

// AppRoles maps role slug → actions for one app. Every app has the implicit
// action "<app>:access", which every role includes.
type AppRoles map[string][]string

// CompileGrant turns a grant into the identity policy it stands for
// (docs/04-authorization.md, "Grants: simple-mode compilation").
func CompileGrant(g Grant, roles AppRoles) (Policy, error) {
	effect := g.Effect
	if effect == "" {
		effect = Allow
	}
	access := g.App + ":access"
	var actions []string
	switch effect {
	case Deny:
		actions = []string{g.App + ":*"}
	case Allow:
		if len(g.Roles) == 0 {
			return Policy{}, fmt.Errorf("grant %s: at least one role is required", g.ID)
		}
		actions = []string{access}
		for _, r := range g.Roles {
			acts, ok := roles[r]
			if !ok {
				return Policy{}, fmt.Errorf("grant %s: app %q has no role %q", g.ID, g.App, r)
			}
			for _, a := range acts {
				if !slices.Contains(actions, a) {
					actions = append(actions, a)
				}
			}
		}
	default:
		return Policy{}, fmt.Errorf("grant %s: bad effect %q", g.ID, effect)
	}
	conds := map[string]any{}
	for k, v := range g.Conditions {
		conds[k] = v
	}
	if g.ExpiresAt != nil {
		conds["time.before"] = g.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if len(conds) == 0 {
		conds = nil
	}
	p := Policy{
		ID:         "grant:" + g.ID,
		Name:       fmt.Sprintf("grant %s → %s", g.Principal, g.App),
		Kind:       KindIdentity,
		AttachedTo: g.Principal,
		Source:     "grant",
		Statements: []Statement{{
			Sid:        "grant:" + g.ID,
			Effect:     effect,
			Actions:    actions,
			Resources:  []string{"lk:" + g.App, "lk:" + g.App + "/*"},
			Conditions: conds,
		}},
	}
	return p, Validate(p)
}

// RolesFor returns the app roles fully allowed for the subject: a role counts
// when every one of its actions is allowed on the app.
func (e *Engine) RolesFor(subject Subject, app string, roles AppRoles, ctx Context) []string {
	var out []string
	for name, acts := range roles {
		ok := true
		for _, a := range append([]string{app + ":access"}, acts...) {
			if !e.Decide(Request{Subject: subject, Action: a, Resource: "lk:" + app, Context: ctx}).Allowed {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

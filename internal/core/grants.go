package core

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core/access"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Grant is the domain view of a grant.
type Grant = store.GrantRow

// NewGrant is the input for CreateGrant.
type NewGrant struct {
	Principal  string // user:<id> | group:<slug> | sa:<slug>
	App        string // app slug
	Roles      []string
	Deny       bool // a deny grant blocks the app regardless of other grants
	Conditions map[string]any
	ExpiresAt  *time.Time
}

// checkPrincipal verifies the principal string refers to something real.
func (s *Service) checkPrincipal(ctx context.Context, q *store.Queries, c *checker, field, p string) {
	typ, id, ok := strings.Cut(p, ":")
	if !ok || id == "" {
		c.add(field, "must look like user:<id>, group:<slug> or sa:<slug>")
		return
	}
	var err error
	switch typ {
	case "user":
		_, err = q.GetUser(ctx, s.realm, id)
	case "group":
		_, err = q.GetGroupBySlug(ctx, s.realm, id)
	case "sa":
		_, err = q.GetServiceAccountBySlug(ctx, s.realm, id)
	default:
		c.add(field, "unknown principal type %q (want user, group or sa)", typ)
		return
	}
	if err != nil {
		c.add(field, "%s does not exist", p)
	}
}

// zoneRefs returns zone slugs mentioned by network.zone conditions.
func zoneRefs(conds map[string]any) []string {
	v, ok := conds["network.zone"]
	if !ok {
		return nil
	}
	if m, isMap := v.(map[string]any); isMap {
		for _, inner := range m {
			v = inner
		}
	}
	var out []string
	switch t := v.(type) {
	case string:
		out = append(out, t)
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = append(out, t...)
	}
	return out
}

func (s *Service) checkZoneRefs(ctx context.Context, q *store.Queries, c *checker, field string, conds map[string]any) {
	refs := zoneRefs(conds)
	if len(refs) == 0 {
		return
	}
	zs, err := q.ListZones(ctx, s.realm)
	if err != nil {
		return
	}
	for _, r := range refs {
		if r != ZoneInternet && !slices.ContainsFunc(zs, func(z Zone) bool { return z.Slug == r }) {
			c.add(field, "network zone %q does not exist", r)
		}
	}
}

// normalizeConditions round-trips through JSON so values built in Go
// ([]string, int) look exactly like values read back from the database.
func normalizeConditions(m map[string]any) map[string]any {
	if len(m) == 0 {
		return map[string]any{}
	}
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

// CreateGrant validates and stores a grant.
func (s *Service) CreateGrant(ctx context.Context, a Actor, in NewGrant) (Grant, error) {
	g := Grant{RealmID: s.realm, Principal: in.Principal, Roles: in.Roles, Effect: "allow",
		Conditions: normalizeConditions(in.Conditions), ExpiresAt: in.ExpiresAt, CreatedBy: a.ID}
	if in.Deny {
		g.Effect, g.Roles = "deny", []string{}
	}
	err := s.do(ctx, a, change{action: "grant.created", targetType: "grant", targetID: func() string { return g.ID }, access: true,
		data: func() map[string]any {
			return map[string]any{"principal": g.Principal, "app": in.App, "roles": g.Roles, "effect": g.Effect}
		}},
		func(q *store.Queries) error {
			var c checker
			s.checkPrincipal(ctx, q, &c, "principal", in.Principal)
			app, err := q.GetAppBySlug(ctx, s.realm, in.App)
			if err != nil {
				c.add("app", "app %q does not exist", in.App)
				return c.err()
			}
			g.AppID, g.AppSlug = app.ID, app.Slug
			roles, err := q.ListAppRoles(ctx, app.ID)
			if err != nil {
				return err
			}
			if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
				c.add("expires_at", "must be in the future")
			}
			s.checkZoneRefs(ctx, q, &c, "conditions", g.Conditions)
			if err := c.err(); err != nil {
				return err
			}
			// Compiling proves the roles exist and the conditions are valid.
			if _, err := authz.CompileGrant(access.GrantFromRow(g), access.RolesOf(roles)); err != nil {
				return &ValidationError{Fields: []FieldError{{"grant", err.Error()}}}
			}
			return q.CreateGrant(ctx, &g)
		})
	return g, err
}

// DeleteGrant removes a grant.
func (s *Service) DeleteGrant(ctx context.Context, a Actor, id string) error {
	var g Grant
	return s.do(ctx, a, change{action: "grant.deleted", targetType: "grant", targetID: func() string { return id }, access: true,
		data: func() map[string]any { return map[string]any{"principal": g.Principal, "app": g.AppSlug} }},
		func(q *store.Queries) error {
			var err error
			if g, err = q.GetGrant(ctx, s.realm, id); err != nil {
				return err
			}
			return q.DeleteGrant(ctx, s.realm, id)
		})
}

// ListGrants lists grants, optionally for one principal or app.
func (s *Service) ListGrants(ctx context.Context, principal, appSlug string) ([]Grant, error) {
	f := store.GrantFilter{Principal: principal}
	if appSlug != "" {
		app, err := s.st.Q().GetAppBySlug(ctx, s.realm, appSlug)
		if err != nil {
			return nil, err
		}
		f.AppID = app.ID
	}
	return s.st.Q().ListGrants(ctx, s.realm, f)
}

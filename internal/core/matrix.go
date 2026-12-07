package core

import (
	"context"
	"slices"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core/access"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// MatrixApp is a column of the access matrix.
type MatrixApp struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// MatrixGrant is a grant shown in a group or user cell.
type MatrixGrant struct {
	ID         string         `json:"id"`
	Roles      []string       `json:"roles"`
	Effect     string         `json:"effect"`
	Conditions map[string]any `json:"conditions,omitempty"`
	ExpiresAt  *string        `json:"expires_at,omitempty"`
}

// MatrixRow is a group or user with its cells keyed by app slug.
type MatrixRow struct {
	ID          string                   `json:"id"`
	Name        string                   `json:"name"`                   // slug or username
	DisplayName string                   `json:"display_name,omitempty"` // users: full name
	AvatarURL   string                   `json:"avatar_url,omitempty"`
	Members     int                      `json:"members,omitempty"`
	Grants      map[string][]MatrixGrant `json:"grants"`           // direct grants
	Access      map[string][]string      `json:"access,omitempty"` // users: effective roles
	Groups      []string                 `json:"groups,omitempty"` // users: effective groups
	Status      string                   `json:"status,omitempty"`
}

// Matrix is the who-can-use-what overview (the console's main screen).
type Matrix struct {
	Apps   []MatrixApp `json:"apps"`
	Groups []MatrixRow `json:"groups"`
	Users  []MatrixRow `json:"users"`
	// CustomPolicies counts hand-written policies that may change effective
	// access beyond the grants shown.
	CustomPolicies int `json:"custom_policies"`
}

// AccessMatrix builds the matrix: direct grants for groups and users, and
// each active user's effective roles (best case: strongest sign-in from any
// zone, like the simulator).
func (s *Service) AccessMatrix(ctx context.Context) (Matrix, error) {
	q := s.st.Q()
	apps, err := q.ListApps(ctx, s.realm)
	if err != nil {
		return Matrix{}, err
	}
	m := Matrix{Apps: []MatrixApp{}, Groups: []MatrixRow{}, Users: []MatrixRow{}}
	for _, a := range apps {
		if a.Slug != AdminApp {
			m.Apps = append(m.Apps, MatrixApp{a.Slug, a.Name})
		}
	}
	m.Apps = append(m.Apps, MatrixApp{AdminApp, "Latchkey (admin)"})
	grants, err := q.ListGrants(ctx, s.realm, store.GrantFilter{})
	if err != nil {
		return Matrix{}, err
	}
	byPrincipal := map[string]map[string][]MatrixGrant{}
	for _, g := range grants {
		if byPrincipal[g.Principal] == nil {
			byPrincipal[g.Principal] = map[string][]MatrixGrant{}
		}
		mg := MatrixGrant{ID: g.ID, Roles: g.Roles, Effect: g.Effect, Conditions: g.Conditions}
		if len(mg.Conditions) == 0 {
			mg.Conditions = nil
		}
		if g.ExpiresAt != nil {
			t := g.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")
			mg.ExpiresAt = &t
		}
		byPrincipal[g.Principal][g.AppSlug] = append(byPrincipal[g.Principal][g.AppSlug], mg)
	}
	groups, err := q.ListGroups(ctx, s.realm)
	if err != nil {
		return Matrix{}, err
	}
	for _, g := range groups {
		members, err := q.ListMembers(ctx, g.ID)
		if err != nil {
			return Matrix{}, err
		}
		row := MatrixRow{ID: g.Slug, Name: g.Name, Members: len(members), Grants: byPrincipal["group:"+g.Slug]}
		if row.Grants == nil {
			row.Grants = map[string][]MatrixGrant{}
		}
		m.Groups = append(m.Groups, row)
	}
	policies, err := access.LoadPolicies(ctx, q, s.realm)
	if err != nil {
		return Matrix{}, err
	}
	for _, p := range policies {
		if p.Source != "grant" {
			m.CustomPolicies++
		}
	}
	src, err := authz.NewMemorySource(policies...)
	if err != nil {
		return Matrix{}, err
	}
	eng := authz.NewEngine(src, nil)
	roleRows, err := q.AllAppRoles(ctx, s.realm)
	if err != nil {
		return Matrix{}, err
	}
	evalCtx, err := s.simulationContext(ctx, nil)
	if err != nil {
		return Matrix{}, err
	}
	users, err := s.allUsers(ctx)
	if err != nil {
		return Matrix{}, err
	}
	for _, u := range users {
		row := MatrixRow{ID: u.ID, Name: u.Username, DisplayName: u.DisplayName, AvatarURL: AvatarURL(u), Status: u.Status,
			Grants: byPrincipal["user:"+u.ID], Access: map[string][]string{}}
		if row.Grants == nil {
			row.Grants = map[string][]MatrixGrant{}
		}
		if u.Status == "active" {
			if row.Groups, err = q.EffectiveGroupSlugs(ctx, s.realm, u.ID); err != nil {
				return Matrix{}, err
			}
			subj := authz.Subject{Type: "user", ID: u.ID, Groups: row.Groups}
			for _, a := range m.Apps {
				if r := effectiveRoles(eng, subj, a.Slug, access.RolesOf(roleRows[a.Slug]), evalCtx); len(r) > 0 {
					row.Access[a.Slug] = r
				}
			}
		}
		m.Users = append(m.Users, row)
	}
	slices.SortFunc(m.Users, func(a, b MatrixRow) int { return compareStr(a.Name, b.Name) })
	return m, nil
}

func compareStr(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (s *Service) allUsers(ctx context.Context) ([]User, error) {
	var out []User
	after := ""
	for {
		page, err := s.st.Q().ListUsers(ctx, s.realm, store.UserFilter{After: after, Limit: 500})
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

package core

import (
	"context"
	"errors"
	"slices"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// AdminApp is the slug of Latchkey's own app. Admin rights are ordinary
// grants on it, checked by the same engine as everything else
// (docs/04-authorization.md, "Delegated administration").
const AdminApp = "latchkey"

// Admin API actions, as "latchkey:<resource>.<verb>".
var adminResources = []string{"users", "groups", "apps", "grants", "policies", "zones", "service_accounts", "api_keys", "audit", "settings"}

// Built-in roles of the admin app.
var adminRoles = []RoleSpec{
	{Slug: "owner", Name: "Owner", Description: "Everything, including signing keys", Actions: []string{"latchkey:*"}},
	{Slug: "admin", Name: "Administrator", Description: "Everything except signing keys", Actions: append(actionsFor("read", "write"), "latchkey:audit.read", "latchkey:users.status", "latchkey:groups.members")},
	{Slug: "helpdesk", Name: "Helpdesk", Description: "Read people and groups; manage memberships and account status",
		Actions: []string{"latchkey:users.read", "latchkey:users.status", "latchkey:groups.read", "latchkey:groups.members", "latchkey:apps.read", "latchkey:grants.read"}},
	{Slug: "viewer", Name: "Viewer", Description: "Read-only access to everything except audit", Actions: actionsFor("read")},
}

func actionsFor(verbs ...string) []string {
	var out []string
	for _, r := range adminResources {
		if r == "audit" {
			continue
		}
		for _, v := range verbs {
			out = append(out, "latchkey:"+r+"."+v)
		}
	}
	return out
}

// EnsureBuiltins creates the admin app and its roles if missing, and keeps
// the built-in roles' actions current. Safe to run on every start.
func (s *Service) EnsureBuiltins(ctx context.Context) error {
	_, err := s.GetApp(ctx, AdminApp)
	if errors.Is(err, store.ErrNotFound) {
		_, err = s.CreateApp(ctx, System, NewApp{Slug: AdminApp, Name: "Latchkey", Description: "Latchkey administration",
			Category: "Security", Roles: adminRoles})
		return err
	}
	if err != nil {
		return err
	}
	app, err := s.GetApp(ctx, AdminApp)
	if err != nil {
		return err
	}
	existing, err := s.AppRoles(ctx, app.ID)
	if err != nil {
		return err
	}
	current := map[string][]string{}
	for _, r := range existing {
		current[r.Slug] = r.Actions
	}
	for _, r := range adminRoles {
		if have, ok := current[r.Slug]; ok && slices.Equal(have, r.Actions) {
			continue // unchanged: no write, no audit noise on every start
		}
		if err := s.PutAppRole(ctx, System, AdminApp, r); err != nil {
			return err
		}
	}
	return nil
}

// CreateOwner creates a user with the owner role on Latchkey, plus an API
// key for them (passwords arrive with the login pipeline in P1). It refuses
// to run if any owner grant already exists unless force is set.
func (s *Service) CreateOwner(ctx context.Context, a Actor, username, email string, force bool) (User, string, error) {
	if err := s.EnsureBuiltins(ctx); err != nil {
		return User{}, "", err
	}
	if !force {
		gs, err := s.ListGrants(ctx, "", AdminApp)
		if err != nil {
			return User{}, "", err
		}
		for _, g := range gs {
			for _, r := range g.Roles {
				if r == "owner" && g.Effect == "allow" {
					return User{}, "", errors.New("an owner already exists; use --force to add another")
				}
			}
		}
	}
	u, err := s.CreateUser(ctx, a, NewUser{Username: username, Email: email})
	if err != nil {
		return User{}, "", err
	}
	if _, err := s.CreateGrant(ctx, a, NewGrant{Principal: "user:" + u.ID, App: AdminApp, Roles: []string{"owner"}}); err != nil {
		return User{}, "", err
	}
	_, token, err := s.CreateAPIKey(ctx, a, NewAPIKey{Owner: "user:" + u.ID, Name: "owner bootstrap key"})
	return u, token, err
}

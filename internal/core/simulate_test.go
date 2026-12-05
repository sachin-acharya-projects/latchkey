package core

import (
	"testing"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
)

func TestSimulate(t *testing.T) {
	e := setup(t)
	s, a := e.svc, e.a
	must[App](t)(s.CreateApp(ctx, a, NewApp{Slug: "jellyfin", Name: "Jellyfin", Roles: []RoleSpec{
		{Slug: "viewer", Actions: []string{"jellyfin:stream"}}, {Slug: "admin", Actions: []string{"jellyfin:*"}}}}))
	alice := must[User](t)(s.CreateUser(ctx, a, NewUser{Username: "alice"}))
	bob := must[User](t)(s.CreateUser(ctx, a, NewUser{Username: "bob"}))
	carol := must[User](t)(s.CreateUser(ctx, a, NewUser{Username: "carol"}))
	must[Group](t)(s.CreateGroup(ctx, a, NewGroup{Slug: "family", Name: "Family"}))
	for _, u := range []User{alice, bob} {
		if err := s.AddMember(ctx, a, "family", u.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	g := must[Grant](t)(s.CreateGrant(ctx, a, NewGrant{Principal: "user:" + carol.ID, App: "jellyfin", Roles: []string{"admin"}}))

	res, err := s.Simulate(ctx, ProposedChange{
		AddGrants:      []NewGrant{{Principal: "group:family", App: "jellyfin", Roles: []string{"viewer"}}},
		RemoveGrantIDs: []string{g.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Gained != 2 || res.Lost != 1 || len(res.Changes) != 3 {
		t.Fatalf("got %+v", res)
	}
	// Simulation never saves anything.
	if gs, _ := s.ListGrants(ctx, "", "jellyfin"); len(gs) != 1 {
		t.Fatalf("simulation must not change grants: %d", len(gs))
	}
	// A deny for one member shows as a loss for just that member.
	must[Grant](t)(s.CreateGrant(ctx, a, NewGrant{Principal: "group:family", App: "jellyfin", Roles: []string{"viewer"}}))
	res, err = s.Simulate(ctx, ProposedChange{AddGrants: []NewGrant{{Principal: "user:" + bob.ID, App: "jellyfin", Deny: true}}})
	if err != nil || res.Lost != 1 || res.Changes[0].Username != "bob" {
		t.Fatalf("deny preview: %+v %v", res, err)
	}
	// Invalid proposals are reported per field.
	_, err = s.Simulate(ctx, ProposedChange{AddGrants: []NewGrant{{Principal: "group:family", App: "jellyfin", Roles: []string{"owner"}}},
		PutPolicies: []authz.Policy{{Kind: "nope"}}})
	wantFieldErr(t, err, "add_grants[0]")
	wantFieldErr(t, err, "put_policies[0]")
}

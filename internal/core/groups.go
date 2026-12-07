package core

import (
	"context"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Group is the domain view of a group.
type Group = store.Group

// NewGroup is the input for CreateGroup. Slugs are permanent: grants and
// policies refer to groups as "group:<slug>".
type NewGroup struct {
	Slug        string
	Name        string
	Description string
	ParentSlug  string // optional; nesting is limited to one level
}

func (s *Service) resolveParent(ctx context.Context, q *store.Queries, c *checker, selfID, parentSlug string) *string {
	if parentSlug == "" {
		return nil
	}
	p, err := q.GetGroupBySlug(ctx, s.realm, parentSlug)
	if err != nil {
		c.add("parent", "group %q does not exist", parentSlug)
		return nil
	}
	if p.ID == selfID {
		c.add("parent", "a group cannot be its own parent")
		return nil
	}
	if p.ParentID != nil {
		c.add("parent", "%q is already a sub-group; groups nest only one level deep", parentSlug)
		return nil
	}
	if selfID != "" {
		if n, _ := q.CountChildGroups(ctx, s.realm, selfID); n > 0 {
			c.add("parent", "this group has sub-groups, so it cannot become a sub-group itself")
			return nil
		}
	}
	return &p.ID
}

// CreateGroup validates and stores a group.
func (s *Service) CreateGroup(ctx context.Context, a Actor, in NewGroup) (Group, error) {
	g := Group{RealmID: s.realm, Slug: in.Slug, Name: in.Name, Description: in.Description}
	err := s.do(ctx, a, change{action: "group.created", targetType: "group", targetID: func() string { return g.ID },
		data: func() map[string]any { return map[string]any{"slug": g.Slug} }},
		func(q *store.Queries) error {
			var c checker
			checkSlug(&c, "slug", in.Slug)
			if in.Name == "" {
				c.add("name", "is required")
			}
			g.ParentID = s.resolveParent(ctx, q, &c, "", in.ParentSlug)
			if err := c.err(); err != nil {
				return err
			}
			return q.CreateGroup(ctx, &g)
		})
	return g, conflictField(err, conflict{"slug", "slug", "is already used by another group"})
}

// GroupPatch changes a group's name, description or parent (slug is fixed).
type GroupPatch struct {
	Version     int
	Name        *string
	Description *string
	ParentSlug  *string // "" removes the parent
}

// UpdateGroup applies a patch.
func (s *Service) UpdateGroup(ctx context.Context, a Actor, slug string, p GroupPatch) (Group, error) {
	var g Group
	err := s.do(ctx, a, change{action: "group.updated", targetType: "group", targetID: func() string { return g.ID },
		access: p.ParentSlug != nil},
		func(q *store.Queries) error {
			var err error
			if g, err = q.GetGroupBySlug(ctx, s.realm, slug); err != nil {
				return err
			}
			if p.Version != g.Version {
				return store.ErrStale
			}
			var c checker
			if p.Name != nil {
				if *p.Name == "" {
					c.add("name", "is required")
				}
				g.Name = *p.Name
			}
			if p.Description != nil {
				g.Description = *p.Description
			}
			if p.ParentSlug != nil {
				g.ParentID = s.resolveParent(ctx, q, &c, g.ID, *p.ParentSlug)
			}
			if err := c.err(); err != nil {
				return err
			}
			return q.UpdateGroup(ctx, &g)
		})
	return g, err
}

// DeleteGroup removes a group, its memberships, and grants given to it.
// Sub-groups become top-level groups.
func (s *Service) DeleteGroup(ctx context.Context, a Actor, slug string) error {
	var id string
	return s.do(ctx, a, change{action: "group.deleted", targetType: "group", targetID: func() string { return id }, access: true,
		data: func() map[string]any { return map[string]any{"slug": slug} }},
		func(q *store.Queries) error {
			g, err := q.GetGroupBySlug(ctx, s.realm, slug)
			if err != nil {
				return err
			}
			id = g.ID
			if err := deleteGrantsOf(ctx, q, s.realm, "group:"+slug); err != nil {
				return err
			}
			return q.DeleteGroup(ctx, s.realm, g.ID)
		})
}

func deleteGrantsOf(ctx context.Context, q *store.Queries, realm, principal string) error {
	gs, err := q.ListGrants(ctx, realm, store.GrantFilter{Principal: principal})
	if err != nil {
		return err
	}
	for _, g := range gs {
		if err := q.DeleteGrant(ctx, realm, g.ID); err != nil {
			return err
		}
	}
	return nil
}

// AddMember puts a user in a group; expiresAt (optional) ends it later.
func (s *Service) AddMember(ctx context.Context, a Actor, groupSlug, userID string, expiresAt *time.Time) error {
	var gid string
	return s.do(ctx, a, change{action: "group.member_added", targetType: "group", targetID: func() string { return gid }, access: true,
		data: func() map[string]any {
			return map[string]any{"group": groupSlug, "user_id": userID, "expires_at": expiresAt}
		}},
		func(q *store.Queries) error {
			g, err := q.GetGroupBySlug(ctx, s.realm, groupSlug)
			if err != nil {
				return err
			}
			gid = g.ID
			if _, err := q.GetUser(ctx, s.realm, userID); err != nil {
				return &ValidationError{Fields: []FieldError{{"user_id", "user does not exist"}}}
			}
			return q.AddMember(ctx, store.Membership{GroupID: g.ID, UserID: userID, AddedBy: a.ID, ExpiresAt: expiresAt})
		})
}

// RemoveMember takes a user out of a group.
func (s *Service) RemoveMember(ctx context.Context, a Actor, groupSlug, userID string) error {
	var gid string
	return s.do(ctx, a, change{action: "group.member_removed", targetType: "group", targetID: func() string { return gid }, access: true,
		data: func() map[string]any { return map[string]any{"group": groupSlug, "user_id": userID} }},
		func(q *store.Queries) error {
			g, err := q.GetGroupBySlug(ctx, s.realm, groupSlug)
			if err != nil {
				return err
			}
			gid = g.ID
			return q.RemoveMember(ctx, g.ID, userID)
		})
}

// Member is a group member with display details.
type Member struct {
	UserID      string  `json:"user_id"`
	Username    string  `json:"username"`
	DisplayName string  `json:"display_name"`
	Status      string  `json:"status"`
	AvatarURL   string  `json:"avatar_url,omitempty"`
	ExpiresAt   *string `json:"expires_at"`
}

// GroupMembers lists a group's direct members.
func (s *Service) GroupMembers(ctx context.Context, slug string) ([]Member, error) {
	q := s.st.Q()
	g, err := q.GetGroupBySlug(ctx, s.realm, slug)
	if err != nil {
		return nil, err
	}
	ms, err := q.ListMembers(ctx, g.ID)
	if err != nil {
		return nil, err
	}
	out := []Member{}
	for _, m := range ms {
		u, err := q.GetUser(ctx, s.realm, m.UserID)
		if err != nil {
			continue
		}
		mm := Member{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Status: u.Status, AvatarURL: AvatarURL(u)}
		if m.ExpiresAt != nil {
			t := m.ExpiresAt.UTC().Format(time.RFC3339)
			mm.ExpiresAt = &t
		}
		out = append(out, mm)
	}
	return out, nil
}

// ListGroups lists all groups.
func (s *Service) ListGroups(ctx context.Context) ([]Group, error) {
	return s.st.Q().ListGroups(ctx, s.realm)
}

// EffectiveGroups returns a user's current group slugs (incl. parents).
func (s *Service) EffectiveGroups(ctx context.Context, userID string) ([]string, error) {
	return s.st.Q().EffectiveGroupSlugs(ctx, s.realm, userID)
}

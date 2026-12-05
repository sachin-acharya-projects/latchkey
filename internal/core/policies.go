package core

import (
	"context"
	"encoding/json"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Policy is a stored custom policy (resource, boundary, guardrail or
// hand-written identity policy). Grants are managed separately.
type Policy = store.PolicyRow

// PutPolicy creates (empty ID) or replaces (ID + Version) a policy after
// validating it with the engine.
func (s *Service) PutPolicy(ctx context.Context, a Actor, p authz.Policy, version int) (Policy, error) {
	row := Policy{ID: p.ID, RealmID: s.realm, Name: p.Name, Kind: string(p.Kind), AttachedTo: p.AttachedTo, Source: "custom", Version: version}
	creating := p.ID == ""
	action := "policy.updated"
	if creating {
		action = "policy.created"
	}
	err := s.do(ctx, a, change{action: action, targetType: "policy", targetID: func() string { return row.ID }, access: true,
		data: func() map[string]any {
			return map[string]any{"name": row.Name, "kind": row.Kind, "attached_to": row.AttachedTo}
		}},
		func(q *store.Queries) error {
			var c checker
			if p.Name == "" {
				c.add("name", "is required")
			}
			check := p
			if check.ID == "" {
				check.ID = "new"
			}
			if err := authz.Validate(check); err != nil {
				c.add("statements", "%s", err.Error())
			}
			switch p.Kind {
			case authz.KindIdentity, authz.KindBoundary:
				s.checkPrincipal(ctx, q, &c, "attached_to", p.AttachedTo)
			case authz.KindResource:
				if _, err := q.GetAppBySlug(ctx, s.realm, p.AttachedTo); err != nil {
					c.add("attached_to", "app %q does not exist", p.AttachedTo)
				}
			}
			for i, st := range p.Statements {
				s.checkZoneRefs(ctx, q, &c, "statements["+itoa(i)+"].conditions", st.Conditions)
			}
			if err := c.err(); err != nil {
				return err
			}
			raw, err := json.Marshal(p.Statements)
			if err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &row.Statements); err != nil {
				return err
			}
			if creating {
				return q.CreatePolicy(ctx, &row)
			}
			return q.UpdatePolicy(ctx, &row)
		})
	return row, err
}

// DeletePolicy removes a policy.
func (s *Service) DeletePolicy(ctx context.Context, a Actor, id string) error {
	return s.do(ctx, a, change{action: "policy.deleted", targetType: "policy", targetID: func() string { return id }, access: true},
		func(q *store.Queries) error { return q.DeletePolicy(ctx, s.realm, id) })
}

// ListPolicies lists stored policies.
func (s *Service) ListPolicies(ctx context.Context) ([]Policy, error) {
	return s.st.Q().ListPolicies(ctx, s.realm)
}

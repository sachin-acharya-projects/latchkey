package core

import (
	"context"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// ServiceAccount is the domain view of a machine principal ("sa:<slug>").
type ServiceAccount = store.ServiceAccount

// CreateServiceAccount stores a service account. The slug is permanent.
func (s *Service) CreateServiceAccount(ctx context.Context, a Actor, slug, name, description string) (ServiceAccount, error) {
	var c checker
	checkSlug(&c, "slug", slug)
	if name == "" {
		c.add("name", "is required")
	}
	if err := c.err(); err != nil {
		return ServiceAccount{}, err
	}
	sa := ServiceAccount{RealmID: s.realm, Slug: slug, Name: name, Description: description}
	err := s.do(ctx, a, change{action: "service_account.created", targetType: "service_account", targetID: func() string { return sa.ID },
		data: func() map[string]any { return map[string]any{"slug": slug} }},
		func(q *store.Queries) error { return q.CreateServiceAccount(ctx, &sa) })
	return sa, conflictField(err, conflict{"slug", "slug", "is already used by another service account"})
}

// SetServiceAccountDisabled disables or re-enables a service account.
// Disabling also revokes its API keys.
func (s *Service) SetServiceAccountDisabled(ctx context.Context, a Actor, slug string, disabled bool) (ServiceAccount, error) {
	var sa ServiceAccount
	action := "service_account.enabled"
	if disabled {
		action = "service_account.disabled"
	}
	err := s.do(ctx, a, change{action: action, targetType: "service_account", targetID: func() string { return sa.ID }, access: true},
		func(q *store.Queries) error {
			var err error
			if sa, err = q.GetServiceAccountBySlug(ctx, s.realm, slug); err != nil {
				return err
			}
			sa.Disabled = disabled
			if err := q.UpdateServiceAccount(ctx, &sa); err != nil {
				return err
			}
			if disabled {
				return q.RevokeAPIKeysOf(ctx, s.realm, "sa:"+slug)
			}
			return nil
		})
	return sa, err
}

// DeleteServiceAccount removes a service account, its grants and keys.
func (s *Service) DeleteServiceAccount(ctx context.Context, a Actor, slug string) error {
	var id string
	return s.do(ctx, a, change{action: "service_account.deleted", targetType: "service_account", targetID: func() string { return id }, access: true,
		data: func() map[string]any { return map[string]any{"slug": slug} }},
		func(q *store.Queries) error {
			sa, err := q.GetServiceAccountBySlug(ctx, s.realm, slug)
			if err != nil {
				return err
			}
			id = sa.ID
			if err := deleteGrantsOf(ctx, q, s.realm, "sa:"+slug); err != nil {
				return err
			}
			if err := q.RevokeAPIKeysOf(ctx, s.realm, "sa:"+slug); err != nil {
				return err
			}
			return q.DeleteServiceAccount(ctx, s.realm, sa.ID)
		})
}

// ListServiceAccounts lists service accounts.
func (s *Service) ListServiceAccounts(ctx context.Context) ([]ServiceAccount, error) {
	return s.st.Q().ListServiceAccounts(ctx, s.realm)
}

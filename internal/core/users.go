package core

import (
	"context"
	"errors"
	"strings"

	"github.com/sachin-acharya-projects/latchkey/internal/core/identity"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// User is the domain view of a user.
type User = store.User

// NewUser is the input for CreateUser.
type NewUser struct {
	Username    string
	Email       string
	DisplayName string
	GivenName   string
	FamilyName  string
	Status      string // default "active"; "invited" for invite flows
	Attributes  map[string]any
}

func checkEmail(c *checker, email string) (key *string, value *string) {
	if strings.TrimSpace(email) == "" {
		return nil, nil
	}
	k, err := identity.EmailKey(email)
	if err != nil {
		c.add("email", "is not a valid email address")
		return nil, nil
	}
	v := strings.TrimSpace(email)
	return &k, &v
}

// CreateUser validates and stores a new user.
func (s *Service) CreateUser(ctx context.Context, a Actor, in NewUser) (User, error) {
	var c checker
	key, err := identity.UsernameKey(in.Username)
	if err != nil {
		c.add("username", "%s", strings.TrimPrefix(err.Error(), identity.ErrInvalidUsername.Error()+": "))
	}
	emailKey, email := checkEmail(&c, in.Email)
	status := in.Status
	if status == "" {
		status = "active"
	}
	if status != "active" && status != "invited" {
		c.add("status", "must be active or invited for a new user")
	}
	if err := c.err(); err != nil {
		return User{}, err
	}
	display := in.DisplayName
	if display == "" {
		display = strings.TrimSpace(in.Username)
	}
	u := User{RealmID: s.realm, Username: strings.TrimSpace(in.Username), UsernameKey: key, Email: email, EmailKey: emailKey,
		DisplayName: display, GivenName: in.GivenName, FamilyName: in.FamilyName, Status: status, Attributes: in.Attributes}
	err = s.do(ctx, a, change{action: "user.created", targetType: "user", targetID: func() string { return u.ID },
		data: func() map[string]any { return map[string]any{"username": u.Username} }},
		func(q *store.Queries) error { return q.CreateUser(ctx, &u) })
	return u, conflictField(err,
		conflict{"username", "username", "is already taken (usernames are compared case-insensitively)"},
		conflict{"email", "email", "is already used by another user"})
}

// conflict maps a unique-constraint failure to a field error. match is a
// substring of the driver's message (column or constraint name).
type conflict struct{ match, field, msg string }

// conflictField turns a unique-constraint error into a field error.
func conflictField(err error, cs ...conflict) error {
	if !errors.Is(err, store.ErrConflict) {
		return err
	}
	for _, c := range cs {
		if strings.Contains(err.Error(), c.match) {
			return &ValidationError{Fields: []FieldError{{c.field, c.msg}}}
		}
	}
	return err
}

// UserPatch changes selected fields; nil means unchanged. Version must be
// the version the caller read (optimistic concurrency).
type UserPatch struct {
	Version     int
	Username    *string
	Email       *string // "" clears it
	DisplayName *string
	GivenName   *string
	FamilyName  *string
	Attributes  map[string]any
}

// UpdateUser applies a patch.
func (s *Service) UpdateUser(ctx context.Context, a Actor, id string, p UserPatch) (User, error) {
	var u User
	var changed []string
	err := s.do(ctx, a, change{action: "user.updated", targetType: "user", targetID: func() string { return id },
		data: func() map[string]any { return map[string]any{"fields": changed} }},
		func(q *store.Queries) error {
			var err error
			if u, err = q.GetUser(ctx, s.realm, id); err != nil {
				return err
			}
			if p.Version != u.Version {
				return store.ErrStale
			}
			var c checker
			if p.Username != nil {
				key, err := identity.UsernameKey(*p.Username)
				if err != nil {
					c.add("username", "%s", strings.TrimPrefix(err.Error(), identity.ErrInvalidUsername.Error()+": "))
				}
				u.Username, u.UsernameKey = strings.TrimSpace(*p.Username), key
				changed = append(changed, "username")
			}
			if p.Email != nil {
				u.EmailKey, u.Email = checkEmail(&c, *p.Email)
				u.EmailVerified = false
				changed = append(changed, "email")
			}
			if p.DisplayName != nil {
				u.DisplayName = *p.DisplayName
				changed = append(changed, "display_name")
			}
			if p.GivenName != nil {
				u.GivenName = *p.GivenName
				changed = append(changed, "given_name")
			}
			if p.FamilyName != nil {
				u.FamilyName = *p.FamilyName
				changed = append(changed, "family_name")
			}
			if p.Attributes != nil {
				u.Attributes = p.Attributes
				changed = append(changed, "attributes")
			}
			if err := c.err(); err != nil {
				return err
			}
			return q.UpdateUser(ctx, &u)
		})
	return u, conflictField(err,
		conflict{"username", "username", "is already taken"},
		conflict{"email", "email", "is already used by another user"})
}

// SetUserStatus disables, enables or locks a user. Access changes at once.
func (s *Service) SetUserStatus(ctx context.Context, a Actor, id, status, reason string) (User, error) {
	if status != "active" && status != "disabled" && status != "locked" {
		return User{}, &ValidationError{Fields: []FieldError{{"status", "must be active, disabled or locked"}}}
	}
	var u User
	err := s.do(ctx, a, change{action: "user." + map[string]string{"active": "enabled", "disabled": "disabled", "locked": "locked"}[status],
		targetType: "user", targetID: func() string { return id }, access: true,
		data: func() map[string]any { return map[string]any{"reason": reason} }},
		func(q *store.Queries) error {
			var err error
			if u, err = q.GetUser(ctx, s.realm, id); err != nil {
				return err
			}
			u.Status = status
			u.DisabledReason = nil
			if status != "active" && reason != "" {
				u.DisabledReason = &reason
			}
			return q.UpdateUser(ctx, &u)
		})
	return u, err
}

// DeleteUser removes a user and their memberships.
func (s *Service) DeleteUser(ctx context.Context, a Actor, id string) error {
	var username string
	return s.do(ctx, a, change{action: "user.deleted", targetType: "user", targetID: func() string { return id }, access: true,
		data: func() map[string]any { return map[string]any{"username": username} }},
		func(q *store.Queries) error {
			u, err := q.GetUser(ctx, s.realm, id)
			if err != nil {
				return err
			}
			username = u.Username
			if err := q.RevokeAPIKeysOf(ctx, s.realm, "user:"+id); err != nil {
				return err
			}
			if err := q.DeleteUser(ctx, s.realm, id); err != nil {
				return err
			}
			// Grants attached to the user would be orphaned; remove them too.
			gs, err := q.ListGrants(ctx, s.realm, store.GrantFilter{Principal: "user:" + id})
			if err != nil {
				return err
			}
			for _, g := range gs {
				if err := q.DeleteGrant(ctx, s.realm, g.ID); err != nil {
					return err
				}
			}
			return nil
		})
}

// GetUser loads a user by id.
func (s *Service) GetUser(ctx context.Context, id string) (User, error) {
	return s.st.Q().GetUser(ctx, s.realm, id)
}

// FindUser loads a user by username (any case/width variant).
func (s *Service) FindUser(ctx context.Context, username string) (User, error) {
	key, err := identity.UsernameKey(username)
	if err != nil {
		return User{}, store.ErrNotFound
	}
	return s.st.Q().GetUserByUsernameKey(ctx, s.realm, key)
}

// ListUsers lists users.
func (s *Service) ListUsers(ctx context.Context, f store.UserFilter) ([]User, error) {
	return s.st.Q().ListUsers(ctx, s.realm, f)
}

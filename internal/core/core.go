// Package core is Latchkey's domain layer. Every interface (REST API, CLI,
// GitOps apply, dashboard) changes state through it, so validation, audit
// entries, outbox events and policy reloads happen the same way everywhere.
package core

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Actor is who performs a change; recorded in the audit log.
type Actor struct {
	ID        string // user:<id> | sa:<slug> | cli | system | gitops
	IP        string
	UserAgent string
}

// System is the actor for internal changes.
var System = Actor{ID: "system"}

// FieldError is one validation problem, addressed to a field.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidationError lists every problem found in one request.
type ValidationError struct{ Fields []FieldError }

func (e *ValidationError) Error() string {
	parts := make([]string, len(e.Fields))
	for i, f := range e.Fields {
		parts[i] = f.Field + ": " + f.Message
	}
	return "invalid input: " + strings.Join(parts, "; ")
}

type checker struct{ errs []FieldError }

func (c *checker) add(field, format string, args ...any) {
	c.errs = append(c.errs, FieldError{field, fmt.Sprintf(format, args...)})
}

func (c *checker) err() error {
	if len(c.errs) == 0 {
		return nil
	}
	return &ValidationError{Fields: c.errs}
}

// Re-exported store errors so callers need not import store.
var (
	ErrNotFound = store.ErrNotFound
	ErrConflict = store.ErrConflict
	ErrStale    = store.ErrStale
)

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

func checkSlug(c *checker, field, s string) {
	if !slugRe.MatchString(s) {
		c.add(field, "must be 2–63 characters of lowercase letters, digits and '-', starting with a letter or digit")
	}
}

// Service is the domain layer for one realm.
type Service struct {
	st    *store.Store
	realm string
	// accessChanged is called after a commit that may change access
	// decisions (grants, policies, memberships, roles, user status).
	accessChanged func(context.Context)
}

// New returns a Service. onAccessChange may be nil.
func New(st *store.Store, realm string, onAccessChange func(context.Context)) *Service {
	if onAccessChange == nil {
		onAccessChange = func(context.Context) {}
	}
	return &Service{st: st, realm: realm, accessChanged: onAccessChange}
}

// Realm returns the realm this service manages.
func (s *Service) Realm() string { return s.realm }

// change runs fn in a transaction and records the audit entry and outbox
// event for it. If affectsAccess, the access hook runs after commit.
type change struct {
	action     string // audit action and event topic, e.g. "user.created"
	targetType string
	targetID   func() string // evaluated after fn (ids are assigned inside)
	data       func() map[string]any
	access     bool
}

func (s *Service) do(ctx context.Context, a Actor, ch change, fn func(q *store.Queries) error) error {
	err := s.st.Tx(ctx, func(q *store.Queries) error {
		if err := fn(q); err != nil {
			return err
		}
		data := map[string]any{}
		if ch.data != nil {
			data = ch.data()
		}
		id := ch.targetID()
		if err := q.AppendAudit(ctx, &store.AuditEvent{RealmID: s.realm, Actor: a.ID, Action: ch.action,
			TargetType: ch.targetType, TargetID: id, IP: a.IP, UserAgent: a.UserAgent, Data: data}); err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		payload := map[string]any{"id": id, "actor": a.ID}
		for k, v := range data {
			payload[k] = v
		}
		return q.Enqueue(ctx, &store.OutboxEvent{RealmID: s.realm, Topic: ch.action, Payload: payload})
	})
	if err != nil {
		return err
	}
	if ch.access {
		s.accessChanged(ctx)
	}
	return nil
}

// IsValidation reports whether err is a *ValidationError.
func IsValidation(err error) bool {
	var v *ValidationError
	return errors.As(err, &v)
}

// ListAudit lists audit events, newest first.
func (s *Service) ListAudit(ctx context.Context, f store.AuditFilter) ([]store.AuditEvent, error) {
	return s.st.Q().ListAudit(ctx, s.realm, f)
}

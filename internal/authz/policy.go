// Package authz is Latchkey's policy decision point: one engine shared by
// every enforcement point (forward-auth, OIDC, LDAP, SAML, the admin API and
// the AuthZEN-style evaluation API). See docs/04-authorization.md.
package authz

import (
	"errors"
	"fmt"
	"strings"
)

// Effect is the outcome a statement contributes when it matches.
type Effect string

// Statement effects.
const (
	Allow Effect = "allow"
	Deny  Effect = "deny"
)

// Kind is the layer a policy belongs to.
type Kind string

// Policy kinds (layers).
const (
	KindIdentity  Kind = "identity"  // attached to a principal; grants compile to these
	KindResource  Kind = "resource"  // attached to an App
	KindBoundary  Kind = "boundary"  // caps what a principal can ever do
	KindGuardrail Kind = "guardrail" // realm-wide cap (SCP-like)
)

// Statement is one rule of the policy IR.
type Statement struct {
	Sid        string         `json:"sid,omitempty" yaml:"sid,omitempty"`
	Effect     Effect         `json:"effect" yaml:"effect"`
	Principals []string       `json:"principals,omitempty" yaml:"principals,omitempty"`
	Actions    []string       `json:"actions" yaml:"actions"`
	Resources  []string       `json:"resources" yaml:"resources"`
	Conditions map[string]any `json:"conditions,omitempty" yaml:"conditions,omitempty"`
}

// Policy is a named set of statements attached somewhere.
//
// AttachedTo is a principal ("user:<id>", "group:<slug>", "sa:<slug>",
// "role:<slug>") for identity and boundary policies, an app slug for resource
// policies, and empty for guardrails.
type Policy struct {
	ID         string      `json:"id" yaml:"id"`
	Name       string      `json:"name,omitempty" yaml:"name,omitempty"`
	Kind       Kind        `json:"kind" yaml:"kind"`
	AttachedTo string      `json:"attached_to,omitempty" yaml:"attached_to,omitempty"`
	Source     string      `json:"source,omitempty" yaml:"source,omitempty"` // grant | profile | custom
	Statements []Statement `json:"statements" yaml:"statements"`
}

// CompiledPolicy is a validated policy with its conditions compiled; Sources
// hand these to the engine. Create them with Compile.
type CompiledPolicy struct {
	Policy
	stmts []compiledStatement
}

type compiledStatement struct {
	Statement
	conds []compiledCondition
	// authOnly is true when every condition is an auth.* condition, so a
	// failure can be fixed by stronger or fresher authentication (step-up).
	authOnly bool
}

// Compile validates a policy and prepares it for evaluation.
func Compile(p Policy) (*CompiledPolicy, error) {
	var errs []error
	switch p.Kind {
	case KindIdentity, KindBoundary:
		if !strings.Contains(p.AttachedTo, ":") {
			errs = append(errs, fmt.Errorf("%s policy must be attached to a principal (type:id), got %q", p.Kind, p.AttachedTo))
		}
	case KindResource:
		if p.AttachedTo == "" {
			errs = append(errs, errors.New("resource policy must be attached to an app"))
		}
	case KindGuardrail:
	default:
		errs = append(errs, fmt.Errorf("unknown policy kind %q", p.Kind))
	}
	if len(p.Statements) == 0 {
		errs = append(errs, errors.New("policy has no statements"))
	}
	cp := &CompiledPolicy{Policy: p}
	for i, s := range p.Statements {
		where := fmt.Sprintf("statement %d", i)
		if s.Sid != "" {
			where = fmt.Sprintf("statement %q", s.Sid)
		}
		if s.Effect != Allow && s.Effect != Deny {
			errs = append(errs, fmt.Errorf("%s: effect must be allow or deny, got %q", where, s.Effect))
		}
		if len(s.Actions) == 0 {
			errs = append(errs, fmt.Errorf("%s: at least one action is required", where))
		}
		if len(s.Resources) == 0 {
			errs = append(errs, fmt.Errorf("%s: at least one resource is required", where))
		}
		if len(s.Principals) > 0 && (p.Kind == KindIdentity || p.Kind == KindBoundary) {
			errs = append(errs, fmt.Errorf("%s: principals are implicit for %s policies", where, p.Kind))
		}
		cs := compiledStatement{Statement: s, authOnly: len(s.Conditions) > 0}
		for _, key := range sortedKeys(s.Conditions) {
			c, err := compileCondition(key, s.Conditions[key])
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: condition %q: %w", where, key, err))
				continue
			}
			if !strings.HasPrefix(key, "auth.") {
				cs.authOnly = false
			}
			cs.conds = append(cs.conds, c)
		}
		cp.stmts = append(cp.stmts, cs)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("policy %q: %w", p.ID, err)
	}
	return cp, nil
}

// Validate checks a policy without keeping the compiled form.
func Validate(p Policy) error {
	_, err := Compile(p)
	return err
}

func (s *compiledStatement) principalMatches(kind Kind, subject []string) bool {
	if kind == KindIdentity || kind == KindBoundary {
		return true // only fetched for the subject's own principals
	}
	if len(s.Principals) == 0 {
		return true // resource policies and guardrails default to everyone
	}
	for _, want := range s.Principals {
		for _, have := range subject {
			if globMatch(want, have) {
				return true
			}
		}
	}
	return false
}

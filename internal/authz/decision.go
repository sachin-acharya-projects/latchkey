package authz

import (
	"fmt"
	"strings"
)

// Decision is the engine's answer plus the trace the explainer renders.
type Decision struct {
	Allowed bool    `json:"allowed"`
	Reason  string  `json:"reason"`
	Request Request `json:"-"`
	// Matched are the statements that determined the outcome.
	Matched []StatementTrace `json:"matched,omitempty"`
	// Considered are all statements whose action, resource and principal
	// matched, whether or not their conditions held.
	Considered []StatementTrace `json:"considered,omitempty"`
	// Obligations tell the enforcement point how the subject could succeed,
	// e.g. step_up → redirect to re-authentication instead of a 403.
	Obligations []Obligation `json:"obligations,omitempty"`
}

// StatementTrace records how one statement was evaluated.
type StatementTrace struct {
	PolicyID   string           `json:"policy"`
	PolicyName string           `json:"policy_name,omitempty"`
	Kind       Kind             `json:"kind"`
	Sid        string           `json:"sid,omitempty"`
	Effect     Effect           `json:"effect"`
	Applied    bool             `json:"applied"`
	Conditions []ConditionTrace `json:"conditions,omitempty"`
}

// ConditionTrace records one condition result.
type ConditionTrace struct {
	Key     string `json:"key"`
	Holds   bool   `json:"holds"`
	Unknown bool   `json:"unknown,omitempty"`
	Why     string `json:"why"`
}

// Obligation is an instruction to the enforcement point.
type Obligation struct {
	Type       string   `json:"type"` // step_up
	PolicyID   string   `json:"policy"`
	Sid        string   `json:"sid,omitempty"`
	Conditions []string `json:"conditions,omitempty"`
}

// StepUp reports whether stronger or fresher sign-in could change a deny.
func (d Decision) StepUp() bool {
	for _, o := range d.Obligations {
		if o.Type == "step_up" {
			return true
		}
	}
	return false
}

func (t StatementTrace) label() string {
	name := t.PolicyName
	if name == "" {
		name = t.PolicyID
	}
	if t.Sid != "" {
		return fmt.Sprintf("%s (rule %q)", name, t.Sid)
	}
	return name
}

func (t StatementTrace) reasons(onlyFailed bool) string {
	var parts []string
	for _, c := range t.Conditions {
		if onlyFailed && c.Holds {
			continue
		}
		parts = append(parts, c.Why)
	}
	return strings.Join(parts, "; ")
}

// Explain renders the decision as plain sentences for people (the Access
// Explainer in the dashboard and `latch explain`).
func (d Decision) Explain() string {
	r := d.Request
	var b strings.Builder
	q := fmt.Sprintf("%s → %s on %s", r.Subject.Principal(), r.Action, r.Resource)
	switch d.Reason {
	case ReasonAllowed:
		fmt.Fprintf(&b, "ALLOWED: %s\n", q)
		for _, t := range d.Matched {
			fmt.Fprintf(&b, "  ✔ allowed by %s policy %s", t.Kind, t.label())
			if why := t.reasons(false); why != "" {
				fmt.Fprintf(&b, " — %s", why)
			}
			b.WriteByte('\n')
		}
	case ReasonExplicitDeny:
		fmt.Fprintf(&b, "DENIED: %s\n", q)
		for _, t := range d.Matched {
			fmt.Fprintf(&b, "  ✖ denied by %s policy %s", t.Kind, t.label())
			if why := t.reasons(false); why != "" {
				fmt.Fprintf(&b, " — %s", why)
			}
			b.WriteByte('\n')
		}
		b.WriteString("  An explicit deny always wins over any allow.\n")
	case ReasonGuardrail:
		fmt.Fprintf(&b, "DENIED: %s\n  ✖ no realm guardrail permits this action.\n", q)
	case ReasonSubjectInactive:
		fmt.Fprintf(&b, "DENIED: %s\n  ✖ the account is disabled, locked or does not exist.\n", q)
	case ReasonBoundary:
		fmt.Fprintf(&b, "DENIED: %s\n  ✖ outside %s's permission boundary.\n", q, r.Subject.Principal())
	default:
		fmt.Fprintf(&b, "DENIED: %s\n  ✖ no policy grants this.\n", q)
		for _, t := range d.Considered {
			if t.Effect == Allow && !t.Applied && (t.Kind == KindIdentity || t.Kind == KindResource) {
				fmt.Fprintf(&b, "  • %s policy %s would allow it, but: %s\n", t.Kind, t.label(), t.reasons(true))
			}
		}
	}
	if d.StepUp() {
		b.WriteString("  ↻ Signing in again with a stronger method may allow this (step-up).\n")
	}
	return b.String()
}

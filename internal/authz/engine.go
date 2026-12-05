package authz

import (
	"time"
)

// Source supplies the compiled policies relevant to one request. Storage-backed
// implementations index by attachment; see MemorySource for the in-memory one.
type Source interface {
	// Identity returns identity policies attached to any of the principals.
	Identity(principals []string) []*CompiledPolicy
	// Boundaries returns boundary policies attached to the principal.
	Boundaries(principal string) []*CompiledPolicy
	// Resource returns resource policies attached to the app.
	Resource(app string) []*CompiledPolicy
	// Guardrails returns realm-wide guardrail policies.
	Guardrails() []*CompiledPolicy
}

// Engine evaluates requests against a Source.
type Engine struct {
	src   Source
	clock func() time.Time
}

// NewEngine returns an engine. A nil clock means time.Now.
func NewEngine(src Source, clock func() time.Time) *Engine {
	if clock == nil {
		clock = time.Now
	}
	return &Engine{src: src, clock: clock}
}

// Reason codes returned in Decision.Reason.
const (
	ReasonAllowed      = "allowed"
	ReasonExplicitDeny = "explicit_deny"
	ReasonGuardrail    = "guardrail"
	ReasonBoundary     = "boundary"
	ReasonImplicitDeny = "implicit_deny"
	// ReasonSubjectInactive is set by callers (not the engine) when the
	// subject is disabled, locked or unknown; no policy is evaluated.
	ReasonSubjectInactive = "subject_inactive"
)

// Decide answers one request. The algorithm (docs/04-authorization.md):
//  1. any matching deny wins (identity, resource, boundary or guardrail);
//  2. if guardrails contain allows, the request must match one;
//  3. if the subject has boundaries, the request must match a boundary allow;
//  4. otherwise allow if any identity or resource allow matches;
//  5. otherwise deny (implicit).
//
// Unknown context facts make allow conditions fail and deny conditions hold.
func (e *Engine) Decide(req Request) Decision {
	if req.Context.Now.IsZero() {
		req.Context.Now = e.clock()
	}
	principals := req.Subject.Principals()
	d := Decision{Request: req}

	layers := []layer{
		{KindGuardrail, e.src.Guardrails()},
		{KindResource, e.src.Resource(AppOf(req.Resource))},
		{KindBoundary, e.src.Boundaries(req.Subject.Principal())},
		{KindIdentity, e.src.Identity(principals)},
	}

	var denies, allows []StatementTrace
	denyFixableByStepUp := true
	guardrailHasAllow, guardrailAllowed := false, false
	hasBoundary, boundaryAllowed := false, false
	var stepUp []StatementTrace // auth-only allows that failed only on conditions

	for _, l := range layers {
		for _, p := range l.policies {
			if l.kind == KindBoundary {
				hasBoundary = true
			}
			for i := range p.stmts {
				s := &p.stmts[i]
				if l.kind == KindGuardrail && s.Effect == Allow {
					guardrailHasAllow = true
				}
				if !anyGlob(s.Actions, req.Action) || !anyGlob(s.Resources, req.Resource) || !s.principalMatches(l.kind, principals) {
					continue
				}
				t := StatementTrace{PolicyID: p.ID, PolicyName: p.Name, Kind: l.kind, Sid: s.Sid, Effect: s.Effect}
				holds := true
				for _, c := range s.conds {
					r := c.eval(&req.Context)
					ok := r.holds
					if r.unknown {
						ok = s.Effect == Deny // fail closed
					}
					t.Conditions = append(t.Conditions, ConditionTrace{Key: c.key, Holds: ok, Unknown: r.unknown, Why: r.why})
					if !ok {
						holds = false
					}
				}
				t.Applied = holds
				d.Considered = append(d.Considered, t)
				switch {
				case !holds:
					if s.Effect == Allow && s.authOnly && l.kind != KindBoundary && l.kind != KindGuardrail {
						stepUp = append(stepUp, t)
					}
				case s.Effect == Deny:
					denies = append(denies, t)
					denyFixableByStepUp = denyFixableByStepUp && s.authOnly
				case l.kind == KindGuardrail:
					guardrailAllowed = true
				case l.kind == KindBoundary:
					boundaryAllowed = true
				default:
					allows = append(allows, t)
				}
			}
		}
	}

	switch {
	case len(denies) > 0:
		d.Reason, d.Matched = ReasonExplicitDeny, denies
		if denyFixableByStepUp { // every deny is about sign-in strength or age
			for _, t := range denies {
				d.Obligations = append(d.Obligations, stepUpObligation(t))
			}
		}
	case guardrailHasAllow && !guardrailAllowed:
		d.Reason = ReasonGuardrail
	case hasBoundary && !boundaryAllowed:
		d.Reason = ReasonBoundary
	case len(allows) > 0:
		d.Allowed, d.Reason, d.Matched = true, ReasonAllowed, allows
	default:
		d.Reason = ReasonImplicitDeny
		for _, t := range stepUp {
			d.Obligations = append(d.Obligations, stepUpObligation(t))
		}
	}
	return d
}

type layer struct {
	kind     Kind
	policies []*CompiledPolicy
}

func stepUpObligation(t StatementTrace) Obligation {
	o := Obligation{Type: "step_up", PolicyID: t.PolicyID, Sid: t.Sid}
	for _, c := range t.Conditions {
		if !c.Holds || t.Effect == Deny {
			o.Conditions = append(o.Conditions, c.Key)
		}
	}
	return o
}

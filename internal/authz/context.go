package authz

import (
	"net/netip"
	"time"
)

// Subject is who is asking. Principals are derived from it.
type Subject struct {
	// Type is "user", "sa" (service account) or "role" (assumed IAM role).
	Type string `json:"type" yaml:"type"`
	ID   string `json:"id" yaml:"id"`
	// Groups are the subject's effective group slugs (direct + parent).
	Groups []string `json:"groups,omitempty" yaml:"groups,omitempty"`
}

// Principal is the subject's own principal string, e.g. "user:01J…".
func (s Subject) Principal() string { return s.Type + ":" + s.ID }

// Principals returns the subject's principal followed by its groups.
func (s Subject) Principals() []string {
	out := make([]string, 0, 1+len(s.Groups))
	out = append(out, s.Principal())
	for _, g := range s.Groups {
		out = append(out, "group:"+g)
	}
	return out
}

// Context carries request facts used by conditions. Zero values mean
// "unknown": conditions that need an unknown fact fail closed (an allow does
// not apply, a deny does).
type Context struct {
	IP    netip.Addr `json:"ip,omitzero" yaml:"ip,omitempty"`
	Zones []string   `json:"zones,omitempty" yaml:"zones,omitempty"` // resolved network zones for IP

	// Authenticated is false when there is no interactive session behind the
	// request (e.g. LDAP directory listing); auth.* facts are then unknown.
	Authenticated bool      `json:"authenticated" yaml:"authenticated"`
	AMR           []string  `json:"amr,omitempty" yaml:"amr,omitempty"` // pwd, otp, hwk, swk, mfa, ...
	ACR           string    `json:"acr,omitempty" yaml:"acr,omitempty"` // bronze | silver | gold
	AuthTime      time.Time `json:"auth_time,omitzero" yaml:"auth_time,omitempty"`

	Protocol         string `json:"protocol,omitempty" yaml:"protocol,omitempty"` // fwdauth | oidc | ldap | saml | api | pdp
	DeviceRegistered *bool  `json:"device_registered,omitempty" yaml:"device_registered,omitempty"`

	// Now is the evaluation time; zero means the engine clock.
	Now time.Time `json:"now,omitzero" yaml:"now,omitempty"`
}

// MFA reports whether the session used more than one factor.
func (c Context) MFA() bool {
	for _, m := range c.AMR {
		switch m {
		case "mfa", "otp", "hwk", "swk":
			return true
		}
	}
	return false
}

// Request is one authorization question.
type Request struct {
	Subject  Subject `json:"subject" yaml:"subject"`
	Action   string  `json:"action" yaml:"action"`
	Resource string  `json:"resource" yaml:"resource"`
	Context  Context `json:"context" yaml:"context"`
}

// AppOf returns the app slug of a resource name "lk:<app>[/path]".
func AppOf(resource string) string {
	const prefix = "lk:"
	if len(resource) <= len(prefix) || resource[:len(prefix)] != prefix {
		return ""
	}
	r := resource[len(prefix):]
	for i := 0; i < len(r); i++ {
		if r[i] == '/' {
			return r[:i]
		}
	}
	return r
}

package core

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// RouteRule is one forward-auth route rule of an app.
type RouteRule = store.RouteRule

// NativeAuth says how an app's own credentials are verified.
type NativeAuth = store.NativeAuth

// Route modes and verifiers (ADR-0015).
const (
	ModeSession       = "session"
	ModePublic        = "public"
	ModeLatchkeyToken = "latchkey_token"
	ModeAppNative     = "app_native"

	VerifierPassthrough = "passthrough"
	VerifierIntrospect  = "upstream_introspect"
)

// RouteSettings is an app's complete forward-auth routing configuration.
type RouteSettings struct {
	Rules      []RouteRule `json:"rules" yaml:"rules"`
	NativeAuth *NativeAuth `json:"native_auth,omitempty" yaml:"native_auth,omitempty"`
}

// SetRouteSettings validates and replaces an app's route rules.
func (s *Service) SetRouteSettings(ctx context.Context, a Actor, appSlug string, rs RouteSettings) error {
	var c checker
	needsIntrospect := false
	for i, r := range rs.Rules {
		f := "rules[" + itoa(i) + "]"
		if r.Name == "" {
			c.add(f+".name", "is required (it appears in logs and diagnostics)")
		}
		if len(r.Paths) == 0 {
			c.add(f+".paths", "at least one path pattern is required, e.g. /api/*")
		}
		for _, p := range r.Paths {
			if !strings.HasPrefix(p, "/") {
				c.add(f+".paths", "%q must start with /", p)
			}
		}
		for _, m := range r.Methods {
			if m != strings.ToUpper(m) || strings.ContainsAny(m, " /") {
				c.add(f+".methods", "%q must be an upper-case HTTP method like GET", m)
			}
		}
		switch r.Mode {
		case ModeSession, ModePublic, ModeLatchkeyToken:
			if r.Verifier != "" {
				c.add(f+".verifier", "only app_native rules take a verifier")
			}
		case ModeAppNative:
			switch r.Verifier {
			case VerifierPassthrough:
				if r.RequireHeader == "" && len(r.Zones) == 0 {
					c.add(f+".verifier", "passthrough trusts the app completely; also set require_header (e.g. Authorization) or zones")
				}
			case VerifierIntrospect:
				needsIntrospect = true
			default:
				c.add(f+".verifier", "must be passthrough or upstream_introspect")
			}
		default:
			c.add(f+".mode", "must be session, public, latchkey_token or app_native")
		}
		if r.Unmapped != "" && r.Unmapped != "deny" && r.Unmapped != "pass" {
			c.add(f+".unmapped", "must be deny or pass")
		}
	}
	if n := rs.NativeAuth; n != nil {
		u, err := url.Parse(n.IntrospectURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			c.add("native_auth.introspect_url", "must be an http(s) URL the Latchkey container can reach, e.g. http://gitea:3000/api/v1/user")
		}
		if n.UserField == "" {
			c.add("native_auth.user_field", "is required: the JSON field with the username, e.g. login")
		}
		if n.CacheSeconds < 0 || n.CacheSeconds > 3600 || n.NegativeSeconds < 0 || n.NegativeSeconds > 600 {
			c.add("native_auth", "cache_seconds must be 0–3600 and negative_seconds 0–600")
		}
	} else if needsIntrospect {
		c.add("native_auth", "upstream_introspect rules need native_auth (introspect_url and user_field)")
	}
	var appID string
	err := s.do(ctx, a, change{action: "app.route_rules_changed", targetType: "app", targetID: func() string { return appID }, access: true,
		data: func() map[string]any { return map[string]any{"rules": len(rs.Rules)} }},
		func(q *store.Queries) error {
			app, err := q.GetAppBySlug(ctx, s.realm, appSlug)
			if err != nil {
				return err
			}
			appID = app.ID
			zs, err := q.ListZones(ctx, s.realm)
			if err != nil {
				return err
			}
			for i, r := range rs.Rules {
				for _, z := range r.Zones {
					if z != ZoneInternet && !slices.ContainsFunc(zs, func(x Zone) bool { return x.Slug == z }) {
						c.add("rules["+itoa(i)+"].zones", "network zone %q does not exist", z)
					}
				}
			}
			if err := c.err(); err != nil {
				return err
			}
			for i := range rs.Rules {
				if rs.Rules[i].Unmapped == "" {
					rs.Rules[i].Unmapped = "deny"
				}
			}
			if n := rs.NativeAuth; n != nil {
				if n.CacheSeconds == 0 {
					n.CacheSeconds = 60
				}
				if n.NegativeSeconds == 0 {
					n.NegativeSeconds = 10
				}
			}
			if err := q.ReplaceRouteRules(ctx, app.ID, rs.Rules); err != nil {
				return err
			}
			return q.SetNativeAuth(ctx, app.ID, rs.NativeAuth)
		})
	return err
}

// GetRouteSettings returns an app's route rules and native-auth settings.
func (s *Service) GetRouteSettings(ctx context.Context, appID string) (RouteSettings, error) {
	q := s.st.Q()
	rules, err := q.RouteRules(ctx, appID)
	if err != nil {
		return RouteSettings{}, err
	}
	rs := RouteSettings{Rules: rules}
	n, err := q.GetNativeAuth(ctx, appID)
	switch {
	case err == nil:
		rs.NativeAuth = &n
	case !errors.Is(err, store.ErrNotFound):
		return RouteSettings{}, err
	}
	if rs.Rules == nil {
		rs.Rules = []RouteRule{}
	}
	return rs, nil
}

// MatchRule returns the first rule matching a request, or nil (use the
// default: session).
func MatchRule(rules []RouteRule, method, path string, hasHeader func(string) bool) *RouteRule {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	for i := range rules {
		r := &rules[i]
		if len(r.Methods) > 0 && !slices.Contains(r.Methods, method) {
			continue
		}
		if r.RequireHeader != "" && !hasHeader(r.RequireHeader) {
			continue
		}
		for _, p := range r.Paths {
			if globPath(p, path) {
				return r
			}
		}
	}
	return nil
}

// globPath matches a path pattern where '*' matches any run of characters
// (including '/'), so "/api/*" covers "/api/v1/user".
func globPath(pattern, path string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == path
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(path, parts[0]) {
		return false
	}
	rest := path[len(parts[0]):]
	for i, p := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(rest, p)
		}
		j := strings.Index(rest, p)
		if j < 0 {
			return false
		}
		rest = rest[j+len(p):]
	}
	return true
}

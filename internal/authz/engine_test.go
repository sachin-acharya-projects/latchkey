package authz

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

var fixtureNow = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

type fixture struct {
	Roles    map[string]AppRoles `yaml:"roles"`
	Grants   []Grant             `yaml:"grants"`
	Policies []Policy            `yaml:"policies"`
	Cases    []struct {
		Name    string `yaml:"name"`
		Request struct {
			Subject  Subject `yaml:"subject"`
			Action   string  `yaml:"action"`
			Resource string  `yaml:"resource"`
			Context  struct {
				IP               string    `yaml:"ip"`
				Zones            []string  `yaml:"zones"`
				Authenticated    bool      `yaml:"authenticated"`
				AMR              []string  `yaml:"amr"`
				ACR              string    `yaml:"acr"`
				AuthTime         time.Time `yaml:"auth_time"`
				Protocol         string    `yaml:"protocol"`
				DeviceRegistered *bool     `yaml:"device_registered"`
				Now              time.Time `yaml:"now"`
			} `yaml:"context"`
		} `yaml:"request"`
		Want struct {
			Allowed bool     `yaml:"allowed"`
			Reason  string   `yaml:"reason"`
			Matched []string `yaml:"matched"` // sids or policy ids
			StepUp  *bool    `yaml:"step_up"`
		} `yaml:"want"`
	} `yaml:"cases"`
}

func loadFixture(t *testing.T, path string) (fixture, *Engine) {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	policies := slices.Clone(f.Policies)
	for _, g := range f.Grants {
		p, err := CompileGrant(g, f.Roles[g.App])
		if err != nil {
			t.Fatal(err)
		}
		policies = append(policies, p)
	}
	src, err := NewMemorySource(policies...)
	if err != nil {
		t.Fatal(err)
	}
	return f, NewEngine(src, func() time.Time { return fixtureNow })
}

func TestFixtures(t *testing.T) {
	files, _ := filepath.Glob("testdata/cases/*.yaml")
	if len(files) == 0 {
		t.Fatal("no fixtures")
	}
	total := 0
	for _, file := range files {
		f, eng := loadFixture(t, file)
		for _, c := range f.Cases {
			total++
			t.Run(strings.TrimSuffix(filepath.Base(file), ".yaml")+"/"+c.Name, func(t *testing.T) {
				rc := c.Request.Context
				ctx := Context{Zones: rc.Zones, Authenticated: rc.Authenticated, AMR: rc.AMR, ACR: rc.ACR,
					AuthTime: rc.AuthTime, Protocol: rc.Protocol, DeviceRegistered: rc.DeviceRegistered, Now: rc.Now}
				if rc.IP != "" {
					ctx.IP = netip.MustParseAddr(rc.IP)
				}
				d := eng.Decide(Request{Subject: c.Request.Subject, Action: c.Request.Action, Resource: c.Request.Resource, Context: ctx})
				if d.Allowed != c.Want.Allowed {
					t.Fatalf("allowed=%v, want %v\n%s", d.Allowed, c.Want.Allowed, d.Explain())
				}
				if c.Want.Reason != "" && d.Reason != c.Want.Reason {
					t.Fatalf("reason=%s, want %s\n%s", d.Reason, c.Want.Reason, d.Explain())
				}
				for _, m := range c.Want.Matched {
					if !slices.ContainsFunc(d.Matched, func(s StatementTrace) bool { return s.Sid == m || s.PolicyID == m }) {
						t.Fatalf("expected %q among matched statements\n%s", m, d.Explain())
					}
				}
				if c.Want.StepUp != nil && d.StepUp() != *c.Want.StepUp {
					t.Fatalf("step_up=%v, want %v\n%s", d.StepUp(), *c.Want.StepUp, d.Explain())
				}
			})
		}
	}
	t.Logf("%d authorization cases", total)
}

func TestRolesFor(t *testing.T) {
	_, eng := loadFixture(t, "testdata/cases/core.yaml")
	roles := AppRoles{"viewer": {"jellyfin:stream"}, "admin": {"jellyfin:*"}}
	got := eng.RolesFor(Subject{Type: "user", ID: "alice", Groups: []string{"family"}}, "jellyfin", roles, Context{})
	if !slices.Equal(got, []string{"viewer"}) {
		t.Fatalf("got %v", got)
	}
	got = eng.RolesFor(Subject{Type: "user", ID: "sachin"}, "jellyfin", roles, Context{})
	if !slices.Equal(got, []string{"admin", "viewer"}) {
		t.Fatalf("got %v", got)
	}
}

func TestCompileRejectsBadPolicies(t *testing.T) {
	bad := []Policy{
		{ID: "a", Kind: "nope", Statements: []Statement{{Effect: Allow, Actions: []string{"x"}, Resources: []string{"y"}}}},
		{ID: "b", Kind: KindIdentity, AttachedTo: "alice", Statements: []Statement{{Effect: Allow, Actions: []string{"x"}, Resources: []string{"y"}}}},
		{ID: "c", Kind: KindGuardrail},
		{ID: "d", Kind: KindGuardrail, Statements: []Statement{{Effect: "maybe", Actions: []string{"x"}, Resources: []string{"y"}}}},
		{ID: "e", Kind: KindGuardrail, Statements: []Statement{{Effect: Deny, Actions: []string{"x"}, Resources: []string{"y"},
			Conditions: map[string]any{"network.planet": "mars"}}}},
		{ID: "f", Kind: KindGuardrail, Statements: []Statement{{Effect: Deny, Actions: []string{"x"}, Resources: []string{"y"},
			Conditions: map[string]any{"network.cidr": []any{"not-a-cidr"}}}}},
		{ID: "g", Kind: KindIdentity, AttachedTo: "user:a", Statements: []Statement{{Effect: Allow, Principals: []string{"*"}, Actions: []string{"x"}, Resources: []string{"y"}}}},
		{ID: "h", Kind: KindGuardrail, Statements: []Statement{{Effect: Deny, Actions: []string{"x"}, Resources: []string{"y"},
			Conditions: map[string]any{"auth.acr": map[string]any{"gte": "platinum"}}}}},
	}
	for _, p := range bad {
		if err := Validate(p); err == nil {
			t.Errorf("policy %s: expected validation error", p.ID)
		}
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		p, s string
		want bool
	}{
		{"*", "anything", true},
		{"gitea:*", "gitea:repo.write", true},
		{"gitea:*", "giteax:repo", false},
		{"lk:jellyfin/*", "lk:jellyfin/library/kids", true},
		{"lk:jellyfin/*", "lk:jellyfin", false},
		{"jellyfin:admin*", "jellyfin:admin.users", true},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"*a*b*", "xxaxxbxx", true},
		{"", "", true},
	}
	for _, c := range cases {
		if got := globMatch(c.p, c.s); got != c.want {
			t.Errorf("globMatch(%q,%q)=%v want %v", c.p, c.s, got, c.want)
		}
	}
}

func TestExplainMentionsWhy(t *testing.T) {
	_, eng := loadFixture(t, "testdata/cases/layers.yaml")
	d := eng.Decide(Request{Subject: Subject{Type: "user", ID: "alice", Groups: []string{"family"}}, Action: "jellyfin:access",
		Resource: "lk:jellyfin", Context: Context{IP: netip.MustParseAddr("203.0.113.9"), Zones: []string{"internet"}}})
	out := d.Explain()
	for _, want := range []string{"DENIED", "zone-lock", "internet", "explicit deny"} {
		if !strings.Contains(out, want) {
			t.Errorf("explanation missing %q:\n%s", want, out)
		}
	}
}

func BenchmarkDecide(b *testing.B) {
	raw, _ := os.ReadFile("testdata/cases/layers.yaml")
	var f fixture
	_ = yaml.Unmarshal(raw, &f)
	policies := f.Policies
	for _, g := range f.Grants {
		p, _ := CompileGrant(g, f.Roles[g.App])
		policies = append(policies, p)
	}
	src, _ := NewMemorySource(policies...)
	eng := NewEngine(src, nil)
	req := Request{Subject: Subject{Type: "user", ID: "alice", Groups: []string{"family"}}, Action: "jellyfin:access",
		Resource: "lk:jellyfin", Context: Context{IP: netip.MustParseAddr("100.64.0.7"), Zones: []string{"tailnet"}}}
	b.ReportAllocs()
	for b.Loop() {
		_ = eng.Decide(req)
	}
}

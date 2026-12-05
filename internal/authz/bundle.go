package authz

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Bundle is a portable set of app roles, grants and policies. It is the
// offline input for `latch explain -f` and the authz part of GitOps files.
type Bundle struct {
	Roles    map[string]AppRoles `yaml:"roles" json:"roles"`
	Grants   []Grant             `yaml:"grants" json:"grants"`
	Policies []Policy            `yaml:"policies" json:"policies"`
}

// LoadBundle reads a YAML bundle from disk.
func LoadBundle(path string) (Bundle, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // reading an operator-chosen file is the point
	if err != nil {
		return Bundle{}, err
	}
	var b Bundle
	if err := yaml.Unmarshal(raw, &b); err != nil {
		return Bundle{}, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

// CompiledPolicies returns raw policies plus compiled grants.
func (b Bundle) CompiledPolicies() ([]Policy, error) {
	out := append([]Policy(nil), b.Policies...)
	for _, g := range b.Grants {
		p, err := CompileGrant(g, b.Roles[g.App])
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Source compiles the bundle into an in-memory policy source.
func (b Bundle) Source() (*MemorySource, error) {
	ps, err := b.CompiledPolicies()
	if err != nil {
		return nil, err
	}
	return NewMemorySource(ps...)
}

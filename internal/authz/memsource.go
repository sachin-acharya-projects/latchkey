package authz

import (
	"fmt"
	"sync"
)

// MemorySource holds compiled policies in memory, indexed by attachment.
// The store-backed source will load into the same indexes and swap them
// atomically on change events.
type MemorySource struct {
	mu         sync.RWMutex
	identity   map[string][]*CompiledPolicy
	boundary   map[string][]*CompiledPolicy
	resource   map[string][]*CompiledPolicy
	guardrails []*CompiledPolicy
}

// NewMemorySource compiles and indexes the policies. It fails on the first
// invalid policy or duplicate ID.
func NewMemorySource(policies ...Policy) (*MemorySource, error) {
	m := &MemorySource{}
	if err := m.Replace(policies); err != nil {
		return nil, err
	}
	return m, nil
}

// Replace swaps the whole policy set atomically.
func (m *MemorySource) Replace(policies []Policy) error {
	identity := map[string][]*CompiledPolicy{}
	boundary := map[string][]*CompiledPolicy{}
	resource := map[string][]*CompiledPolicy{}
	var guardrails []*CompiledPolicy
	seen := map[string]bool{}
	for _, p := range policies {
		if p.ID == "" {
			return fmt.Errorf("policy %q has no id", p.Name)
		}
		if seen[p.ID] {
			return fmt.Errorf("duplicate policy id %q", p.ID)
		}
		seen[p.ID] = true
		cp, err := Compile(p)
		if err != nil {
			return err
		}
		switch p.Kind {
		case KindIdentity:
			identity[p.AttachedTo] = append(identity[p.AttachedTo], cp)
		case KindBoundary:
			boundary[p.AttachedTo] = append(boundary[p.AttachedTo], cp)
		case KindResource:
			resource[p.AttachedTo] = append(resource[p.AttachedTo], cp)
		case KindGuardrail:
			guardrails = append(guardrails, cp)
		}
	}
	m.mu.Lock()
	m.identity, m.boundary, m.resource, m.guardrails = identity, boundary, resource, guardrails
	m.mu.Unlock()
	return nil
}

// Identity implements Source.
func (m *MemorySource) Identity(principals []string) []*CompiledPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*CompiledPolicy
	for _, p := range principals {
		out = append(out, m.identity[p]...)
	}
	return out
}

// Boundaries implements Source.
func (m *MemorySource) Boundaries(principal string) []*CompiledPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.boundary[principal]
}

// Resource implements Source.
func (m *MemorySource) Resource(app string) []*CompiledPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.resource[app]
}

// Guardrails implements Source.
func (m *MemorySource) Guardrails() []*CompiledPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.guardrails
}

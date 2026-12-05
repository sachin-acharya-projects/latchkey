package api

import (
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestSpecCoversRoutes fails when a route exists in code but not in
// api/openapi.yaml, or the spec lists an operation the code lacks.
func TestSpecCoversRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	inSpec := map[string]bool{}
	for path, ops := range spec.Paths {
		for method := range ops {
			if method == "parameters" {
				continue
			}
			inSpec[strings.ToUpper(method)+" "+v1+path] = true
		}
	}
	s, _ := New(nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	inCode := map[string]bool{}
	for _, r := range s.Routes() {
		inCode[r] = true
		if !inSpec[r] {
			t.Errorf("route %q is missing from api/openapi.yaml", r)
		}
	}
	for r := range inSpec {
		if !inCode[r] {
			t.Errorf("api/openapi.yaml lists %q, which the server does not implement", r)
		}
	}
}

package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestEveryAPIOperationHasACLICommand keeps the CLI and the REST API in
// step: each operation in api/openapi.yaml names the CLI command that
// performs it (x-cli), and that command must exist.
func TestEveryAPIOperationHasACLICommand(t *testing.T) {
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
	topLevel := map[string]bool{"whoami": true, "grant": true, "explain": true, "audit": true}
	n := 0
	for path, ops := range spec.Paths {
		for method, op := range ops {
			if method == "parameters" {
				continue
			}
			n++
			m, _ := op.(map[string]any)
			cli, _ := m["x-cli"].(string)
			if cli == "" {
				t.Errorf("%s %s has no x-cli: add a CLI command for it (owner requirement: CLI parity)", strings.ToUpper(method), path)
				continue
			}
			words := strings.Fields(cli)
			if len(words) == 1 && topLevel[words[0]] {
				continue
			}
			subs, ok := cliSubcommands[words[0]]
			if !ok || len(words) < 2 || !slices.Contains(subs, words[1]) {
				t.Errorf("%s %s names CLI command %q, which does not exist", strings.ToUpper(method), path, cli)
			}
		}
	}
	if n < 40 {
		t.Fatalf("only %d operations found; spec parsing broke?", n)
	}
}

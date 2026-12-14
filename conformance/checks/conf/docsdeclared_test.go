// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package conf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	cidocs "github.com/officina-sdv/officina-sdv/conformance/checks/ci/docscommands"
)

func registryEntries(t *testing.T) []cidocs.Entry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(cidocs.RegistryPath)))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Commands []cidocs.Entry `json:"commands"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Commands
}

// Every registry entry delegated to a scenario is declared by that
// scenario, and every declared form is registered against it.
func TestDelegatedEntriesAreDeclared(t *testing.T) {
	declared := DocsCommands()
	inSuite := map[string]bool{}
	for _, c := range Checks() {
		inSuite[c.Name] = true
	}
	keys := map[string]map[string]bool{}
	for check, forms := range declared {
		if !inSuite[check] {
			t.Errorf("%s declares documented commands but is not in the conformance suite", check)
		}
		keys[check] = map[string]bool{}
		for _, f := range forms {
			keys[check][cidocs.Key(f)] = true
		}
	}
	registered := map[string]map[string]bool{}
	for _, e := range registryEntries(t) {
		if e.Kind != cidocs.KindCommand || !strings.HasPrefix(e.Check, "conf.") || e.Check == "conf.docs-commands" {
			continue
		}
		k := cidocs.Key(e.Command)
		if registered[e.Check] == nil {
			registered[e.Check] = map[string]bool{}
		}
		registered[e.Check][k] = true
		if !keys[e.Check][k] {
			t.Errorf("%s: %q is delegated to %s, which does not declare it", e.Page, e.Command, e.Check)
		}
	}
	for check, forms := range declared {
		for _, f := range forms {
			if !registered[check][cidocs.Key(f)] {
				t.Errorf("%s declares %q, which no registry entry delegates to it", check, f)
			}
		}
	}
}

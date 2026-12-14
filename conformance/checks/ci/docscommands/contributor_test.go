// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/docscommands"
)

const repoRoot = "../../../.."

// The offline check names a registry entry may map to are the offline checks
// of the project.
func TestOfflineCheckNames(t *testing.T) {
	want := []string{
		"ci.charts", "ci.docs-commands", "ci.exceptions", "ci.lint", "ci.lockcheck", "ci.policy-tests",
		"ci.repro", "ci.schemas", "ci.signoff", "ci.spdx", "ci.unit",
	}
	if got := docscommands.OfflineChecks(); !reflect.DeepEqual(got, want) {
		t.Fatalf("offline check names:\n got %q\nwant %q", got, want)
	}
}

// The contributor page shows the commands a contributor runs before a push,
// and the registry maps each of them to the offline check that runs it.
func TestContributorPageCommands(t *testing.T) {
	const page = "docs/contributing.md"
	want := map[string]string{
		"make lint":     "ci.lint",
		"make unit":     "ci.unit",
		"make spdx":     "ci.spdx",
		"git commit -s": "ci.signoff",
	}

	data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(page)))
	if err != nil {
		t.Fatal(err)
	}
	cmds, err := docscommands.Extract(page, data)
	if err != nil {
		t.Fatal(err)
	}
	var documented []string
	for _, c := range cmds {
		documented = append(documented, c.Text)
	}
	if wantDocumented := []string{"make lint", "make unit", "make spdx", "git commit -s"}; !reflect.DeepEqual(documented, wantDocumented) {
		t.Errorf("commands on %s:\n got %q\nwant %q", page, documented, wantDocumented)
	}

	data, err = os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(docscommands.RegistryPath)))
	if err != nil {
		t.Fatal(err)
	}
	var registry struct {
		Commands []docscommands.Entry `json:"commands"`
	}
	if err := yaml.Unmarshal(data, &registry); err != nil {
		t.Fatal(err)
	}
	registered := map[string]string{}
	for _, e := range registry.Commands {
		if e.Page == page {
			registered[e.Command] = e.Check
		}
	}
	if !reflect.DeepEqual(registered, want) {
		t.Errorf("registry entries of %s:\n got %v\nwant %v", page, registered, want)
	}
}

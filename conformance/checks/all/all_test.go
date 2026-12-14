// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package all_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/all"
)

const repoRoot = "../../.."

// offlineChecks are the offline checks of the project, sorted by name.
var offlineChecks = []string{
	"ci.charts", "ci.docs-commands", "ci.exceptions", "ci.lint", "ci.lockcheck", "ci.policy-tests",
	"ci.repro", "ci.schemas", "ci.signoff", "ci.spdx", "ci.unit",
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Importing this package registers exactly the offline checks of the project.
func TestOfflineChecks(t *testing.T) {
	var got []string
	for _, c := range checks.Default.BySuite(checks.SuiteOffline) {
		got = append(got, c.Name)
	}
	if !slices.Equal(got, offlineChecks) {
		t.Fatalf("registered offline checks:\n got %q\nwant %q", got, offlineChecks)
	}
}

// The workflow of the pull request checks has one job per offline check,
// named after it, and no other job.
func TestOneWorkflowJobPerOfflineCheck(t *testing.T) {
	workflow := readRepoFile(t, ".github/workflows/ci.yml")
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^    name: (\S+)$`).FindAllStringSubmatch(workflow, -1) {
		got = append(got, m[1])
	}
	slices.Sort(got)
	if !slices.Equal(got, offlineChecks) {
		t.Fatalf("workflow jobs:\n got %q\nwant %q", got, offlineChecks)
	}
}

// The offline checks section of the Makefile has one target per offline
// check, plus the two helper targets that install or download their inputs.
func TestOneMakeTargetPerOfflineCheck(t *testing.T) {
	makefile := readRepoFile(t, "Makefile")
	_, section, ok := strings.Cut(makefile, "##@ Offline checks\n")
	if !ok {
		t.Fatal("the Makefile has no offline checks section")
	}
	section, _, _ = strings.Cut(section, "\n##@ ")
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^([a-z-]+):.*## `).FindAllStringSubmatch(section, -1) {
		got = append(got, m[1])
	}
	want := []string{"chart-deps", "lint-tools"}
	for _, name := range offlineChecks {
		want = append(want, strings.TrimPrefix(name, "ci."))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("offline check targets:\n got %q\nwant %q", got, want)
	}
}

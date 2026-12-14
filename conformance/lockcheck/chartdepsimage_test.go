// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"os"
	"strings"
	"testing"
)

// The deployer image copies the tracked charts from its build context: the
// context keeps the committed dependency archives, as a clean checkout holds
// them.
func TestImageBuildContextKeepsTheChartDependencies(t *testing.T) {
	data, err := os.ReadFile("../../.dockerignore")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "charts/") && strings.Contains(l, "/charts") && strings.Count(l, "/") >= 2 {
			t.Errorf(".dockerignore excludes %q, which holds committed chart dependency archives", l)
		}
	}
}

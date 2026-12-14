// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// TestModuleChartsMatchTheModules keeps the list of placed chart archives in
// step with the charts the OpenTofu modules install.
func TestModuleChartsMatchTheModules(t *testing.T) {
	re := regexp.MustCompile(`\$\{var\.chart_archives\}/([a-z0-9-]+)/chart\.tgz`)
	used := map[string]bool{}
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "..", "bootloader", "tofu", "*", "*.tf"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no OpenTofu files found: %v", err)
	}
	for _, p := range files {
		data, err := os.ReadFile(p) //nolint:gosec // repository file
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(data), -1) {
			used[m[1]] = true
		}
	}
	listed := map[string]bool{}
	for _, c := range moduleCharts {
		listed[c] = true
	}
	for c := range used {
		if !listed[c] {
			t.Errorf("a module installs %s, which is not placed in chart-archives", c)
		}
	}
	for c := range listed {
		if !used[c] {
			t.Errorf("chart-archives places %s, which no module installs", c)
		}
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// Every rendering of the add-ons gets the lab's DNS zone, which the cluster
// resolver's in-cluster names use: the options come from labAddonOptions
// only, never from a literal that could leave the zone out.
func TestAddonOptionsCarryTheLabZone(t *testing.T) {
	cfg, _ := existingLab(t)
	o := labAddonOptions(cfg, "addons", nil, stages.RunningMirror{Host: "harbor.example"})
	if o.Zone == "" || o.Zone != cfg.Lab.DNSZone || o.AddonsDir != "addons" || o.MirrorHost != "harbor.example" {
		t.Errorf("labAddonOptions: %+v", o)
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// The one literal is labAddonOptions' own.
	total := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		data, err := os.ReadFile(f) //nolint:gosec // the package's own sources
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(data), "stages.AddonOptions{"); n > 0 {
			total += n
			if !strings.Contains(string(data), "func labAddonOptions(") || n > 1 {
				t.Errorf("%s builds stages.AddonOptions itself instead of with labAddonOptions", f)
			}
		}
	}
	if total != 1 {
		t.Errorf("%d stages.AddonOptions literals in the package, want only labAddonOptions'", total)
	}
}

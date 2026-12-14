// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

func TestCephReadinessOptIn(t *testing.T) {
	base := string(readFile(t, filepath.Join(testdata, "valid", "lab-existing-cluster.yaml")))
	cfg, err := config.Load([]byte(base), defaults)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PoC.CephAuthWarningReadiness.Enabled {
		t.Fatal("enabled by default")
	}
	enabled := base + "\npoc:\n  cephAuthWarningReadiness:\n    enabled: true\n"
	cfg, err = config.Load([]byte(enabled), defaults)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.PoC.CephAuthWarningReadiness.Enabled {
		t.Fatal("lost explicit allowance")
	}
	for name, input := range map[string]string{
		"profile":        strings.Replace(enabled, "profile: small", "profile: minimum", 1),
		"conformance":    strings.Replace(enabled, "enabled: true", "enabled: false", 1),
		"unknown policy": enabled + "    anythingElse: true\n",
		"malformed":      strings.Replace(enabled, "    enabled: true", `    enabled: "true"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := config.Load([]byte(input), defaults); err == nil {
				t.Fatal("accepted invalid opt-in")
			}
		})
	}
}

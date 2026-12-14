// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/faults"
)

func getenv(v string) func(string) string {
	return func(k string) string {
		if k == faults.EnvVar {
			return v
		}
		return ""
	}
}

// The deployer honours a fault point only on a test lab; elsewhere it says
// once that the variable is ignored.
func TestFaultPointsOnlyOnTestLabs(t *testing.T) {
	var errOut bytes.Buffer
	cfg := &config.Config{}
	cfg.Conformance.Enabled = true
	p := faultPoints(cfg, getenv("stage-3"), &errOut)
	if p.Target() != "stage-3" || errOut.Len() != 0 {
		t.Errorf("test lab: target %q, stderr %q", p.Target(), errOut.String())
	}

	errOut.Reset()
	cfg.Conformance.Enabled = false
	p = faultPoints(cfg, getenv("stage-3"), &errOut)
	if p.Target() != "" || !strings.Contains(errOut.String(), faults.EnvVar+" is ignored") {
		t.Errorf("work lab: target %q, stderr %q", p.Target(), errOut.String())
	}

	errOut.Reset()
	p = faultPoints(cfg, getenv(""), &errOut)
	if p.Target() != "" || errOut.Len() != 0 {
		t.Errorf("no variable: target %q, stderr %q", p.Target(), errOut.String())
	}
}

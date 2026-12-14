// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Extra environment reaches the deployer container before its image.
func TestContainerDeployerEnvironment(t *testing.T) {
	d := &ContainerDeployer{Image: "img@sha256:1", ConfigDir: "/lab", StateDir: "/state", Env: []string{"OFFICINA_CONFORMANCE_FAULT=stage-1"}}
	argv := d.Argv([]string{"apply"})
	i := slices.Index(argv, "OFFICINA_CONFORMANCE_FAULT=stage-1")
	img := slices.Index(argv, "img@sha256:1")
	if i < 1 || argv[i-1] != "-e" || i > img {
		t.Errorf("argv %v", argv)
	}
}

func writeLabConfig(t *testing.T, body string) *checks.Env {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lab.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return &checks.Env{Lab: checks.Lab{ConfigPath: p}}
}

// The runner's test-lab tools work only on a lab with conformance.enabled.
func TestRequireTestLab(t *testing.T) {
	on := writeLabConfig(t, "lab: {name: lab1, dnsZone: lab1.example.org}\nconformance: {enabled: true}\n")
	if err := RequireTestLab(on); err != nil {
		t.Errorf("test lab refused: %v", err)
	}
	off := writeLabConfig(t, "lab: {name: lab1, dnsZone: lab1.example.org}\n")
	if err := RequireTestLab(off); !errors.Is(err, ErrNeedsConformance) {
		t.Errorf("lab without conformance: %v", err)
	}
	if err := RequireTestLab(&checks.Env{}); err == nil {
		t.Error("no configuration accepted")
	}
}

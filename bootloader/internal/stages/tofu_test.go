// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// A stage module as shipped: state in the kubernetes backend.
const moduleWithKubernetesBackend = `terraform {
  backend "kubernetes" {
    secret_suffix = "stage2"
    namespace     = "officina-system"
  }
}

resource "terraform_data" "namespace" {
  input = "officina-gateway"
}

resource "terraform_data" "cert_manager" {
  input = "cert-manager"
}
`

// On a fresh lab the plan runs without the kubernetes backend: no state lock,
// no cluster, every resource a creation, and the shipped module untouched.
func TestTofuPlanOnAFreshLabUsesNoClusterBackend(t *testing.T) {
	if _, err := exec.LookPath("tofu"); err != nil {
		t.Skip("tofu is not installed")
	}
	modules := t.TempDir()
	dir := filepath.Join(modules, stages.Modules["stage2"])
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "main.tf")
	if err := os.WriteFile(main, []byte(moduleWithKubernetesBackend), 0o644); err != nil {
		t.Fatal(err)
	}
	// No kubeconfig anywhere: any attempt to reach a cluster fails.
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "absent"))
	t.Setenv("HOME", t.TempDir())

	planDir := t.TempDir()
	out, err := stages.TofuRunner{ModulesDir: modules}.Plan(context.Background(), "stage2", filepath.Join(planDir, "tofu-stage2.plan"))
	if err != nil {
		t.Fatalf("fresh-lab plan: %v", err)
	}
	var plan struct {
		ResourceChanges []struct {
			Address string `json:"address"`
			Change  struct {
				Actions []string `json:"actions"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(out, &plan); err != nil {
		t.Fatalf("plan output: %v", err)
	}
	if len(plan.ResourceChanges) != 2 {
		t.Fatalf("resource changes %+v", plan.ResourceChanges)
	}
	for _, c := range plan.ResourceChanges {
		if strings.Join(c.Change.Actions, ",") != "create" {
			t.Errorf("%s: actions %v, want create", c.Address, c.Change.Actions)
		}
	}
	// The shipped module directory is unchanged: no .terraform, no override.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the module directory was changed: %v", entries)
	}
	// Everything the plan wrote is next to the plan file.
	if _, err := os.Stat(filepath.Join(planDir, "fresh-stage2")); err != nil {
		t.Errorf("no working copy next to the plan file: %v", err)
	}
}

func TestTofuPlanOfAModuleNotInThisRelease(t *testing.T) {
	out, err := stages.TofuRunner{ModulesDir: t.TempDir()}.Plan(context.Background(), "stage3", filepath.Join(t.TempDir(), "p"))
	if err != nil || !strings.Contains(string(out), `"resource_changes": []`) {
		t.Errorf("missing module: %s %v", out, err)
	}
}

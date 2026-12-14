// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// OpenTofu prints a resource's error as a diagnostic: the summary, then the
// resource and source lines, then the detail. The deployer's error carries
// the summary and the detail, not the source lines: "Error upgrading chart
// with helm_release.harbor," alone says nothing about the cause.
func TestTofuErrorCarriesTheDiagnosticDetail(t *testing.T) {
	modules := t.TempDir()
	dir := filepath.Join(modules, stages.Modules["stage3"])
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("# module\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "tofu")
	script := `#!/bin/sh
cat >&2 <<'EOF'
╷
│ Error: Error upgrading chart
│
│   with helm_release.harbor,
│   on harbor.tf line 89, in resource "helm_release" "harbor":
│   89: resource "helm_release" "harbor" {
│
│ cannot patch "officina-harbor-trivy" with kind StatefulSet: StatefulSet.apps
│ "officina-harbor-trivy" is invalid: spec: Forbidden: updates to statefulset
│ spec for fields other than 'replicas' are forbidden
╵
╷
│ Error: Error acquiring the state lock
│
│ Error message: the state is already locked by another tofu client
╵
EOF
exit 1
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { //nolint:gosec // test script
		t.Fatal(err)
	}
	r := stages.TofuRunner{Binary: bin, ModulesDir: modules, Kubeconfig: "/run/officina/kubeconfig"}
	err := r.Apply(context.Background(), "stage3", filepath.Join(t.TempDir(), "p.plan"))
	if err == nil {
		t.Fatal("no error")
	}
	msg := err.Error()
	for _, want := range []string{
		"Error upgrading chart (helm_release.harbor): cannot patch \"officina-harbor-trivy\" with kind StatefulSet",
		"updates to statefulset spec for fields other than 'replicas' are forbidden",
		"Error acquiring the state lock: Error message: the state is already locked by another tofu client",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
	for _, unwanted := range []string{"on harbor.tf line", "89: resource"} {
		if strings.Contains(msg, unwanted) {
			t.Errorf("error carries the source line %q:\n%s", unwanted, msg)
		}
	}
}

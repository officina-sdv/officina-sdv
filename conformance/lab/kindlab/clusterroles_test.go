// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// On servers, stage 1 applies the cluster roles of the deployer and of the
// conformance runner (and the service-account issuer discovery binding) on
// the first server; without them the deployer's certificate may not even
// read its run Lease. Create applies the same files of the stage-1 role on
// the control-plane node, with the same server-side apply and field
// manager.
func TestCreateAppliesTheStage1ClusterRoles(t *testing.T) {
	e := newAuthEnv(t)
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	log := strings.Join(readLines(t, e.engineLog), "\n")
	want := "exec -i officina-lab0-control-plane kubectl --kubeconfig /etc/kubernetes/admin.conf apply --server-side --field-manager=officina-bootloader -f -"
	if !strings.Contains(log, want) {
		t.Errorf("engine calls lack %q:\n%s", want, log)
	}
	applied := e.read(e.engineState + ".applied")
	for _, f := range []string{"deployer-rbac.yaml", "issuer-discovery.yaml"} {
		data, err := os.ReadFile(filepath.Join(repoRoot, "bootloader", "ansible", "roles", "csr_signer", "files", f))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(applied, string(data)) {
			t.Errorf("applied manifests lack the stage-1 file %s:\n%s", f, applied)
		}
	}
	for _, w := range []string{"name: officina:deployer", "name: officina:conformance", "name: officina-system",
		"name: officina-service-account-issuer-discovery"} {
		if !strings.Contains(applied, w) {
			t.Errorf("applied manifests lack %q", w)
		}
	}
}

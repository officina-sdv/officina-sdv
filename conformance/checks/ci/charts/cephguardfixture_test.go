// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestCephGuardOrderFixture(t *testing.T) {
	root := "../../../.."
	cfg, err := os.ReadFile(filepath.Join(root, "conformance/fixtures/ceph-readiness-order/testdata/config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var policy map[string]any
	if err := yaml.Unmarshal(cfg, &policy); err != nil {
		t.Fatal(err)
	}
	values := map[string]any{"guardImage": "mirror/officina-handshake@sha256:" + strings.Repeat("a", 64), "observerConfig": policy, "sentinel": "candidate-one"}
	b, err := yaml.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "values.yaml")
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("helm", "template", "guard-order", filepath.Join(root, "conformance/fixtures/ceph-readiness-order"), "--namespace", "officina-readiness-order-test", "-f", path)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("render: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{"argocd.argoproj.io/hook: PreSync", "argocd.argoproj.io/sync-wave: \"-2\"", "argocd.argoproj.io/sync-wave: \"-1\"", "ceph-guard", "runAsUser: 65532", "readOnlyRootFilesystem: true", "candidate-one", "resourceNames: [rook-ceph]", "verbs: [list]"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"verbs: [patch]", "resources: [secrets]", "hostPath:", "cluster-admin", "kind: ClusterRole"} {
		if strings.Contains(text, bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
	command = exec.Command("helm", "template", "guard-order", filepath.Join(root, "conformance/fixtures/ceph-readiness-order"), "--namespace", "rook-ceph", "-f", path)
	if _, err := command.CombinedOutput(); err == nil {
		t.Fatal("accepted production namespace")
	}
}

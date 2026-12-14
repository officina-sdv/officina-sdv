// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

const conformanceDigest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

// conformanceEntry is a lock entry of the stage conformance; extra lines
// replace or add fields.
func conformanceEntry(kind string, extra ...string) string {
	lines := []string{
		"  - name: conformance-test-image",
		"    kind: " + kind,
		"    version: 0.1.0",
		"    source: ghcr.io/officina-sdv/officina-conformance-test-image",
		"    digest: " + conformanceDigest,
		"    licence: Apache-2.0",
		"    stage: conformance",
		"    sbom:",
		"      path: charts/officina-sdv/sbom/conformance-test-image.spdx.json",
		"      sha256: 05050489ac1f5b77f542648c6ea05bd755c574a24c39c93e512df31ccdd9e014",
	}
	return strings.Join(append(lines, extra...), "\n") + "\n"
}

// lockWith writes the valid lock plus entry to a temporary file.
func lockWith(t *testing.T, entry string) lockcheck.LockInput {
	t.Helper()
	base, err := os.ReadFile(filepath.Join(td, "valid.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "lock.yaml")
	if err := os.WriteFile(p, append(base, []byte(entry)...), 0o600); err != nil {
		t.Fatal(err)
	}
	in := input("valid", "valid")
	in.LockPath = p
	return in
}

const builtFrom = "    builtFrom: 0123456789abcdef0123456789abcdef01234567"

// The stage conformance holds project-built images only; a static sleeper
// built from scratch needs no base image.
func TestConformanceStage(t *testing.T) {
	requireClean(t, run(t, lockWith(t, conformanceEntry("image", builtFrom))))
	requireRule(t, run(t, lockWith(t, conformanceEntry("image"))), lockcheck.RuleSchema)
	requireRule(t, run(t, lockWith(t, conformanceEntry("binary", builtFrom))), lockcheck.RuleSchema)
}

// A conformance image is mirrored only to test labs, so no chart may render
// it.
func TestConformanceImageNotRendered(t *testing.T) {
	in := lockWith(t, conformanceEntry("image", builtFrom))
	rendered := filepath.Join(t.TempDir(), "rendered.yaml")
	manifest := strings.Join([]string{
		"apiVersion: v1", "kind: Pod", "metadata:", "  name: sleeper", "spec:", "  containers:",
		"    - name: sleeper",
		"      image: harbor.lab1.example.org/officina-mirror/officina-sdv/officina-conformance-test-image@" + conformanceDigest,
	}, "\n") + "\n"
	if err := os.WriteFile(rendered, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	in.Rendered = []string{rendered}
	rep := run(t, in)
	requireRule(t, rep, lockcheck.RuleConformanceRendered)
	if len(rep.Findings) != 1 {
		t.Errorf("findings %+v, want the conformance image only", rep.Findings)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const repoRoot = "../../../.."

func repoInput() input {
	return input{
		lock:      filepath.Join(repoRoot, "charts/officina-sdv/components.lock.yaml"),
		approvals: filepath.Join(repoRoot, "licence-approvals.yaml"),
		root:      repoRoot,
	}
}

func gen(t *testing.T, in input) map[string][]byte {
	t.Helper()
	out, err := generate(in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The bill of materials lists every component with its version, digest and
// licence, and the elected licence of an OR expression.
func TestElectedLicence(t *testing.T) {
	out := gen(t, input{lock: filepath.Join(repoRoot, "conformance/testdata/lock/dual-licence-or.yaml"),
		approvals: filepath.Join(repoRoot, "conformance/testdata/lock/approvals/valid.yaml"), root: repoRoot})
	readme := string(out["README.md"])
	for _, want := range []string{"cilium", "1.20.4", "sha256:9999999999999999999999999999999999999999999999999999999999999999",
		"Apache-2.0 AND (GPL-2.0-only OR BSD-2-Clause)", "Apache-2.0 AND BSD-2-Clause"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README lacks %q:\n%s", want, readme)
		}
	}
}

// Both files start with the licence header and are the same on every run.
func TestDeterministicWithHeader(t *testing.T) {
	a, b := gen(t, repoInput()), gen(t, repoInput())
	for _, name := range []string{"README.md", "licence-approvals.md"} {
		if !bytes.HasPrefix(a[name], []byte("<!--\nSPDX-FileCopyrightText: ")) || !bytes.Contains(a[name][:200], []byte("SPDX-License-Identifier: Apache-2.0")) {
			t.Errorf("%s does not start with the licence header", name)
		}
		if !bytes.Equal(a[name], b[name]) {
			t.Errorf("%s differs between two runs", name)
		}
	}
}

// The distribution packages of an image that the class distribution-packages
// covers are listed with their licences; the approvals page lists every
// component entry and the class entry.
func TestDistributionPackagesAndApprovals(t *testing.T) {
	out := gen(t, repoInput())
	readme := string(out["README.md"])
	_, pkgs, ok := strings.Cut(readme, "## Distribution packages")
	// The deployer image is pinned by the release notes, not by the lock; the
	// locked base image of the deployer is.
	if !ok || !strings.Contains(pkgs, "| debian-13-slim | ") || !strings.Contains(pkgs, "GPL-") {
		t.Errorf("no distribution packages of the locked images under the class:\n%.2000s", pkgs)
	}
	approvals := string(out["licence-approvals.md"])
	for _, want := range []string{"distribution-packages", "GPL-2.0-only"} {
		if !strings.Contains(approvals, want) {
			t.Errorf("approvals page lacks %q", want)
		}
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, "licence-approvals.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if c, ok := strings.CutPrefix(strings.TrimSpace(line), "- component: "); ok && !strings.Contains(approvals, c) {
			t.Errorf("approvals page lacks the component entry %s", c)
		}
	}
}

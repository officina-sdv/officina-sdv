// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

// bomRepo is a checkout with the valid lock fixture, its SBOMs, the valid
// approvals and a deployer package list.
func bomRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	cp := func(src, dst string) {
		t.Helper()
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(root, filepath.FromSlash(dst))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cp(filepath.Join(td, "valid.yaml"), lockcheck.LockFile)
	cp(filepath.Join(td, "approvals", "valid.yaml"), lockcheck.ApprovalsFile)
	entries, err := os.ReadDir(filepath.Join(td, "sbom"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		cp(filepath.Join(td, "sbom", e.Name()), lockcheck.SBOMDir+"/"+e.Name())
	}
	p := filepath.Join(root, filepath.FromSlash(lockcheck.DeployerPackages))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("# SPDX-License-Identifier: Apache-2.0\n# comment\npython3 3.13.5-1\nopenssh-client 1:10.0p1-7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func writeBOM(t *testing.T, root string) {
	t.Helper()
	files, err := lockcheck.GenerateBOM(lockcheck.BOMInputFor(root))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, filepath.FromSlash(lockcheck.BOMDir))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The bill of materials lists the deployer image's distribution packages
// from its package list.
func TestBOMListsTheDeployerPackages(t *testing.T) {
	files, err := lockcheck.GenerateBOM(lockcheck.BOMInputFor(bomRepo(t)))
	if err != nil {
		t.Fatal(err)
	}
	readme := string(files["README.md"])
	_, section, ok := strings.Cut(readme, "## Deployer image packages")
	if !ok {
		t.Fatalf("no deployer package section:\n%s", readme)
	}
	for _, want := range []string{"| officina-bootloader | python3 | 3.13.5-1 |", "| officina-bootloader | openssh-client | 1:10.0p1-7 |"} {
		if !strings.Contains(section, want) {
			t.Errorf("deployer packages lack %q:\n%s", want, section)
		}
	}
	if strings.Contains(section, "comment") {
		t.Error("a comment line of the package list is listed as a package")
	}
}

// A committed bill of materials that is not the generated one is a finding
// of the lock check; a current one is not.
func TestStaleBOMIsALockcheckFinding(t *testing.T) {
	root := bomRepo(t)
	writeBOM(t, root)
	findings, err := lockcheck.CheckBOM(root)
	if err != nil || len(findings) != 0 {
		t.Fatalf("current BOM: findings %v, err %v", findings, err)
	}
	readme := filepath.Join(root, filepath.FromSlash(lockcheck.BOMDir), "README.md")
	if err := os.WriteFile(readme, []byte("stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err = lockcheck.CheckBOM(root)
	if err != nil || len(findings) != 1 || findings[0].Rule != lockcheck.RuleBOM ||
		!strings.Contains(findings[0].Message, "docs/bom/README.md is not current") || !strings.Contains(findings[0].Message, "make bom") {
		t.Errorf("stale BOM: findings %v, err %v", findings, err)
	}
	if err := os.RemoveAll(filepath.Join(root, "docs")); err != nil {
		t.Fatal(err)
	}
	if findings, _ := lockcheck.CheckBOM(root); len(findings) != 2 {
		t.Errorf("missing BOM: findings %v, want both files named", findings)
	}
}

// ci.lockcheck runs the bill-of-materials check.
func TestLockcheckRunsTheBOMCheck(t *testing.T) {
	root := bomRepo(t)
	writeBOM(t, root)
	if err := os.WriteFile(filepath.Join(root, "docs", "bom", "licence-approvals.md"), []byte("stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := checks.Default.Lookup("ci.lockcheck")
	r := checks.Execute(context.Background(), c, &checks.Env{RepoRoot: root})
	if !strings.Contains(strings.Join(r.Observations, "\n"), "docs/bom/licence-approvals.md is not current") {
		t.Errorf("verdict %s, observations %v", r.Verdict, r.Observations)
	}
}

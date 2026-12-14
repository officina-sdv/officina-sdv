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

// writeInventory writes a licence inventory whose snapshot list holds the
// given "name version licence" entries.
func writeInventory(t *testing.T, root string, entries ...[3]string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("# SPDX-License-Identifier: Apache-2.0\nimage: officina-bootloader\ndistributionPackages:\n  base: []\n  snapshot:\n")
	if len(entries) == 0 {
		b.WriteString("    []\n")
	}
	for _, e := range entries {
		b.WriteString("    - name: " + e[0] + "\n      version: \"" + e[1] + "\"\n      licence: \"" + e[2] + "\"\n")
	}
	p := filepath.Join(root, filepath.FromSlash(lockcheck.Inventory))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

var listed = [][3]string{{"python3", "3.13.5-1", "PSF-2.0"}, {"openssh-client", "1:10.0p1-7", "BSD-2-Clause"}}

// The inventory's snapshot list is the package list, with a licence for
// every package.
func TestInventoryMatchesThePackageList(t *testing.T) {
	root := bomRepo(t)
	writeInventory(t, root, listed...)
	if f, err := lockcheck.CheckInventory(root); err != nil || len(f) != 0 {
		t.Fatalf("matching inventory: findings %v, err %v", f, err)
	}
	for name, c := range map[string]struct {
		entries [][3]string
		want    string
	}{
		"package missing": {listed[:1], "openssh-client 1:10.0p1-7 is not in the snapshot list"},
		"other version":   {[][3]string{listed[0], {"openssh-client", "1:9.9p1-1", "BSD-2-Clause"}}, "openssh-client has version 1:9.9p1-1"},
		"extra package":   {append(append([][3]string{}, listed...), [3]string{"curl", "8.0", "curl"}), "curl is not on the package list"},
		"no licence":      {[][3]string{listed[0], {"openssh-client", "1:10.0p1-7", ""}}, "openssh-client has no licence"},
		"empty inventory": {nil, "python3 3.13.5-1 is not in the snapshot list"},
	} {
		t.Run(name, func(t *testing.T) {
			root := bomRepo(t)
			writeInventory(t, root, c.entries...)
			f, err := lockcheck.CheckInventory(root)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, x := range f {
				found = found || x.Rule == lockcheck.RuleInventory && strings.Contains(x.Message, c.want)
			}
			if !found {
				t.Errorf("findings %v lack %q", f, c.want)
			}
		})
	}
}

// ci.lockcheck runs the inventory check.
func TestLockcheckRunsTheInventoryCheck(t *testing.T) {
	root := bomRepo(t)
	writeInventory(t, root, listed[:1]...)
	writeBOM(t, root)
	c, _ := checks.Default.Lookup("ci.lockcheck")
	r := checks.Execute(context.Background(), c, &checks.Env{RepoRoot: root})
	if !strings.Contains(strings.Join(r.Observations, "\n"), "openssh-client 1:10.0p1-7 is not in the snapshot list") {
		t.Errorf("verdict %s, observations %v", r.Verdict, r.Observations)
	}
}

// The bill of materials takes the deployer packages' licences from the
// inventory.
func TestBOMDeployerPackageLicences(t *testing.T) {
	root := bomRepo(t)
	writeInventory(t, root, listed...)
	files, err := lockcheck.GenerateBOM(lockcheck.BOMInputFor(root))
	if err != nil {
		t.Fatal(err)
	}
	readme := string(files["README.md"])
	for _, want := range []string{"| Image | Package | Version | Licence |", "| officina-bootloader | python3 | 3.13.5-1 | PSF-2.0 |",
		"| officina-bootloader | openssh-client | 1:10.0p1-7 | BSD-2-Clause |", "bootloader/licences/inventory.yaml"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README lacks %q", want)
		}
	}
}

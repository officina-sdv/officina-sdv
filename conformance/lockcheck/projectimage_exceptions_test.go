// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

// TestExceptionsVulnerabilityProjectImageBeforePin covers an exception for a
// project image built from this repository before its release is pinned in
// the lock: the name is accepted, any other name outside the lock is not.
func TestExceptionsVulnerabilityProjectImageBeforePin(t *testing.T) {
	dir := t.TempDir()
	doc := `apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: VulnerabilityExceptions
exceptions:
  - vulnerability: CVE-2026-60002
    components: [officina-bootloader]
    reason: Names the deployer image, which is pinned only at its release
    expires: "2026-11-30"
    approver: Officina SDV maintainers
  - vulnerability: CVE-2026-60003
    components: [officina-dashboard]
    reason: Names an image that is neither locked nor built from the repository
    expires: "2026-11-30"
    approver: Officina SDV maintainers
`
	p := filepath.Join(dir, "vulnerability-exceptions.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := lockcheck.VulnerabilityCheck(p, exceptionsFixture("lock.yaml"), exceptionsToday)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings %v, want exactly one for officina-dashboard", findings)
	}
	requireFinding(t, findings, "officina-dashboard", "lock")
}

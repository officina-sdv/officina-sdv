// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

// TestSecuritySnapshot covers the second pinned source of the class
// distribution-packages: the Debian security archive, snapshotted on the same
// date as the main archive.
func TestSecuritySnapshot(t *testing.T) {
	t.Run("same date accepted", func(t *testing.T) {
		requireClean(t, run(t, input("gpl-distro-package-from-security-snapshot", "valid")))
	})
	t.Run("unpinned security source refused", func(t *testing.T) {
		requireRule(t, run(t, input("gpl-distro-package-security-snapshot-floating-url", "valid")), lockcheck.RuleSchema)
	})
	t.Run("different date refused", func(t *testing.T) {
		requireRule(t, run(t, input("gpl-distro-package-security-snapshot-other-date", "valid")), lockcheck.RuleDistributionUnpinned)
	})
}

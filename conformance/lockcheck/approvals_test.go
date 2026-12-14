// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

// A component entry may approve a GPL language package of an SBOM, by package
// name, for the unmodified upstream images its scope names, and only for them.
func TestLanguagePackageApproval(t *testing.T) {
	t.Run("approved for its upstream image", func(t *testing.T) {
		requireClean(t, run(t, input("gpl-language-package-in-sbom", "language-package-approved")))
	})
	t.Run("approved for another image", func(t *testing.T) {
		requireRule(t, run(t, input("gpl-language-package-in-sbom", "language-package-other-image")), lockcheck.RuleLanguagePackageGPL)
	})
	t.Run("never for a project image", func(t *testing.T) {
		requireRule(t, run(t, input("gpl-language-package-in-project-image", "language-package-approved")), lockcheck.RuleLanguagePackageGPL)
	})
}

// The scope "CI tool, not shipped" covers a binary or toolchain entry and
// never an image.
func TestCIToolScope(t *testing.T) {
	t.Run("CI tools", func(t *testing.T) {
		requireClean(t, run(t, input("ci-tool-gpl", "ci-tool")))
	})
	t.Run("image component", func(t *testing.T) {
		requireRule(t, run(t, input("ci-tool-scope-on-image", "ci-tool")), lockcheck.RuleApprovalScope)
	})
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command argocd-inclusions writes the watch list of Argo CD's application
// controller, generated from the controller's ClusterRole files. Run it from
// the repository root (make argocd-inclusions).
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/charts"
)

func main() {
	data, err := charts.ArgoCDInclusions(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, "argocd-inclusions:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.FromSlash(charts.ArgoCDInclusionsPath), data, 0o644); err != nil { //nolint:gosec // a file of the checkout
		fmt.Fprintln(os.Stderr, "argocd-inclusions:", err)
		os.Exit(1)
	}
}

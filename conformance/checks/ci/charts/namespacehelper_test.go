// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"testing"
)

// Every copy of the namespace helper is the same file.
func TestNamespaceHelperCopiesAreEqual(t *testing.T) {
	copies := []string{"databases", "object-store", "audit", "workflows", "conformance"}
	ref, err := os.ReadFile("../../../../charts/platform/namespaces/templates/_namespace.tpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range copies {
		data, err := os.ReadFile("../../../../charts/platform/" + c + "/templates/_namespace.tpl") //nolint:gosec // repository file
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != string(ref) {
			t.Errorf("charts/platform/%s/templates/_namespace.tpl differs from the namespaces chart's copy", c)
		}
	}
}

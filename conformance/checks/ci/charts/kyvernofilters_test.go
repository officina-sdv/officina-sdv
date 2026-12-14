// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"strings"
	"testing"
)

// The namespace defaults give every namespace that existed before admission
// (default, kube-public, kube-node-lease) its default-deny policy. Kyverno
// ignores whatever its resource filters list, and the chart's default
// filters list kube-public and kube-node-lease; only kube-system, which the
// stages own, stays filtered.
func TestKyvernoFiltersLeaveTheEarlierNamespaces(t *testing.T) {
	root := renderRootDocs(t)
	app := named(root, "Application", "admission")
	vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
	docs := installedDocs(t, "charts/platform/admission", "admission", "kyverno", vals)
	filters := ""
	for _, cm := range docsOfKind(docs, "ConfigMap") {
		if s, ok := anyMap(cm["data"])["resourceFilters"].(string); ok {
			filters = s
		}
	}
	if filters == "" {
		t.Fatal("no Kyverno ConfigMap with resource filters rendered")
	}
	for _, ns := range []string{"kube-public", "kube-node-lease"} {
		if strings.Contains(filters, "[*/*,"+ns+",*]") {
			t.Errorf("Kyverno filters out namespace %s", ns)
		}
	}
	if !strings.Contains(filters, "[*/*,kube-system,*]") {
		t.Error("kube-system is no longer filtered")
	}
}

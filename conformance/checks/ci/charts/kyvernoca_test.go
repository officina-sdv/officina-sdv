// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"strings"
	"testing"
)

// Kyverno verifies image signatures against the lab mirror, whose
// certificate chains to the lab CA: the root application gives Kyverno's
// controllers the lab CA, and the admission controller mounts it. Without
// it the signature policy denies every pod ("certificate signed by unknown
// authority").
func TestKyvernoTrustsTheLabCA(t *testing.T) {
	root := renderRootDocs(t)
	app := named(root, "Application", "admission")
	vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
	ca, _ := dig(vals, "lab", "caCertificate").(string)
	if !strings.Contains(ca, "BEGIN CERTIFICATE") {
		t.Fatalf("the admission Application has no lab CA: %q", ca)
	}
	if got := dig(vals, "kyverno", "global", "caCertificates", "data"); got != ca {
		t.Fatalf("kyverno.global.caCertificates.data %v, want the lab CA", got)
	}

	docs := installedDocs(t, "charts/platform/admission", "admission", "kyverno", vals)
	found := false
	for _, cm := range docsOfKind(docs, "ConfigMap") {
		for _, v := range anyMap(cm["data"]) {
			if s, _ := v.(string); strings.Contains(s, strings.TrimSpace(ca)) {
				found = true
			}
		}
	}
	if !found {
		t.Error("no ConfigMap of the admission chart holds the lab CA for Kyverno")
	}
}

func anyMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

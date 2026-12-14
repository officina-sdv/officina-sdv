// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"testing"
)

// Cilium's Gateway refuses in-cluster clients, so the cluster resolver
// answers harbor.<zone> with Harbor core's Service and the clients reach
// core's TLS port directly: the namespaces that use the registry allow
// egress to Harbor core's pods on 8443.
func TestRegistryClientsReachHarborCoreDirectly(t *testing.T) {
	app := named(renderRootDocs(t), "Application", "namespaces")
	vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
	docs := renderChartDocs(t, "charts/platform/namespaces", "namespaces", "argocd", vals)
	for _, ns := range []string{"kyverno", "officina-handshake", "officina-workflows"} {
		ok := false
		for _, p := range docsOfKind(docs, "NetworkPolicy") {
			if dig(p, "metadata", "namespace") != ns {
				continue
			}
			for _, e := range anyList(dig(p, "spec", "egress")) {
				em, _ := e.(map[string]any)
				toHarbor := false
				for _, to := range anyList(em["to"]) {
					tm, _ := to.(map[string]any)
					if dig(tm, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") == "harbor" &&
						dig(tm, "podSelector", "matchLabels", "component") == "core" {
						toHarbor = true
					}
				}
				for _, port := range anyList(em["ports"]) {
					if toHarbor && fmt.Sprint(port.(map[string]any)["port"]) == "8443" {
						ok = true
					}
				}
			}
		}
		if !ok {
			t.Errorf("namespace %s: no NetworkPolicy allows egress to Harbor core's pods on 8443", ns)
		}
	}
}

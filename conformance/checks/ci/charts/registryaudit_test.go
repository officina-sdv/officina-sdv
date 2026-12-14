// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// The registry's audit log reaches the collector: a syslog input of its
// own, open to the registry's namespace, the registry's egress to it, and
// the registry job that sets the forwarding endpoint.
func TestRegistryAuditLogReachesTheCollector(t *testing.T) {
	root := renderRootDocs(t)
	_, avals := handshakeApp(t, root, "audit")
	adocs := renderChartDocs(t, "charts/platform/audit", "audit", "officina-audit-collector", avals)
	var cfg string
	for _, d := range docsOfKind(adocs, "ConfigMap") {
		if c, ok := dig(d, "data", "fluent-bit.conf").(string); ok {
			cfg += c
		}
	}
	if !strings.Contains(cfg, "Port 5514") || !strings.Contains(cfg, "Tag audit.registry") {
		t.Errorf("collector configuration lacks the registry's syslog input")
	}
	policy := false
	for _, d := range docsOfKind(adocs, "NetworkPolicy") {
		for _, in := range anyList(dig(d, "spec", "ingress")) {
			m := in.(map[string]any)
			from := fmt.Sprint(m["from"])
			for _, p := range anyList(m["ports"]) {
				if strings.Contains(from, "kubernetes.io/metadata.name:harbor") && fmt.Sprint(p.(map[string]any)["port"]) == "5514" {
					policy = true
				}
			}
		}
	}
	if !policy {
		t.Error("no NetworkPolicy lets the registry reach the collector's syslog input")
	}
	tf, err := os.ReadFile("../../../../bootloader/tofu/stage3-foundation/harbor.tf")
	if err != nil || !strings.Contains(string(tf), `to_namespaces = ["officina-audit-collector"]`) || !strings.Contains(string(tf), "port = 5514") {
		t.Errorf("the registry's namespace has no egress to the collector's port 5514: %v", err)
	}
	docs, _ := renderClients(t)
	j := named(docs, "Job", "officina-handshake-harbor")
	if j == nil || !slices.Contains(args(podSpec(t, j)), "--audit-endpoint=audit-collector.officina-audit-collector.svc:5514") {
		t.Error("the registry job does not set the audit forwarding endpoint")
	}
}

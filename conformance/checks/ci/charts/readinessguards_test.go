// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"strings"
	"testing"
)

func TestReadinessMutationGuardCharts(t *testing.T) {
	cfg, err := os.ReadFile("../../../../conformance/fixtures/ceph-readiness-order/testdata/config.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, chart := range []string{"object-store", "identity", "workflows", "audit", "handshake", "conformance", "smoke"} {
		t.Run(chart, func(t *testing.T) {
			values := map[string]any{"lab": map[string]any{"caCertificate": "test-ca"}, "readiness": map[string]any{"enabled": true, "producerImage": "mirror/handshake@sha256:" + strings.Repeat("b", 64), "config": string(cfg)}}
			docs := renderChartDocs(t, "charts/platform/"+chart, "trial", "target", values)
			job := named(docs, "Job", "trial-ceph-guard")
			if job == nil {
				t.Fatal("fresh guard absent")
			}
			if dig(job, "metadata", "namespace") != "officina-handshake" {
				t.Fatal("guard must use the earlier bootstrap namespace")
			}
			hook, wave := "PreSync", "-1"
			if chart == "object-store" {
				hook, wave = "Sync", "1"
			}
			if dig(job, "metadata", "annotations", "argocd.argoproj.io/hook") != hook || dig(job, "metadata", "annotations", "argocd.argoproj.io/sync-wave") != wave {
				t.Fatal("wrong guard phase")
			}
			if dig(job, "spec", "backoffLimit") != 0 {
				t.Fatal("guard retries unexpectedly")
			}
			role := named(docs, "Role", "trial-ceph-guard")
			if role == nil {
				t.Fatal("guard role absent")
			}
			for _, r := range role["rules"].([]any) {
				row := r.(map[string]any)
				for _, v := range row["verbs"].([]any) {
					if v != "get" && v != "list" {
						t.Fatal("write privilege", v)
					}
				}
			}
			defaults := renderChartDocs(t, "charts/platform/"+chart, "trial", "target", map[string]any{"lab": map[string]any{"caCertificate": "test-ca"}})
			if named(defaults, "Job", "trial-ceph-guard") != nil {
				t.Fatal("default guard enabled")
			}
		})
	}
}

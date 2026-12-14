// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import "testing"

// The handshake's CA certificate renews, like every other certificate of the
// product's charts, when a third of its lifetime remains.
func TestHandshakeCertificateRenewsAtAThird(t *testing.T) {
	docs := renderApplications(t, nil)["handshake"]
	cert := named(docs, "Certificate", "officina-handshake-lab-ca")
	if cert == nil {
		t.Fatal("the handshake Application renders no Certificate officina-handshake-lab-ca")
	}
	if got := dig(cert, "spec", "renewBeforePercentage"); got != 33 && got != int64(33) && got != float64(33) {
		t.Errorf("officina-handshake-lab-ca renewBeforePercentage %v, want 33", got)
	}
}

// The Ceph cluster runs no exporter: its Deployments run as root with the
// data directory mounted and are no declared component.
func TestCephClusterRunsNoExporter(t *testing.T) {
	var cluster map[string]any
	for app, docs := range renderApplications(t, nil) {
		if c := named(docs, "CephCluster", "rook-ceph"); c != nil {
			if cluster != nil {
				t.Fatalf("a second CephCluster in %s", app)
			}
			cluster = c
		}
	}
	if cluster == nil {
		t.Fatal("no Application renders the CephCluster rook-ceph")
	}
	if dig(cluster, "spec", "monitoring", "metricsDisabled") != true {
		t.Errorf("CephCluster monitoring %v, want metricsDisabled true", dig(cluster, "spec", "monitoring"))
	}
}

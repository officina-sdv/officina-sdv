// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// The identity provider sends its login and admin events of realms
// officina and master to the audit collector over syslog with TLS, trusting
// the lab CA; the collector has a syslog TLS input for them, open to the
// identity provider's namespace only.
func TestKeycloakEventsReachTheCollector(t *testing.T) {
	root := renderRootDocs(t)

	_, ivals := handshakeApp(t, root, "identity")
	ca, _ := dig(ivals, "lab", "caCertificate").(string)
	if !strings.Contains(ca, "BEGIN CERTIFICATE") {
		t.Fatalf("the identity Application does not receive lab.caCertificate")
	}
	idocs := renderChartDocs(t, "charts/platform/identity", "identity", "keycloak", ivals)
	cm := named(idocs, "ConfigMap", "lab-ca")
	if cm == nil || dig(cm, "data", "ca.crt") != ca {
		t.Errorf("ConfigMap lab-ca %v", cm)
	}
	kc := named(idocs, "Keycloak", "keycloak")
	if kc == nil {
		t.Fatal("no Keycloak")
	}
	if dig(kc, "spec", "truststores", "lab-ca", "configMap", "name") != "lab-ca" {
		t.Errorf("truststores %v", dig(kc, "spec", "truststores"))
	}
	opts := map[string]string{}
	for _, o := range anyList(dig(kc, "spec", "additionalOptions")) {
		m := o.(map[string]any)
		opts[fmt.Sprint(m["name"])] = fmt.Sprint(m["value"])
	}
	for k, v := range map[string]string{
		"log":                 "console,syslog",
		"log-syslog-endpoint": "audit-collector.officina-audit-collector.svc:6514",
		"log-syslog-protocol": "ssl-tcp",
		"log-syslog-output":   "json",
		"log-syslog-app-name": "keycloak",
		"spi-events-listener--jboss-logging--success-level": "info",
	} {
		if opts[k] != v {
			t.Errorf("Keycloak option %s = %q, want %q", k, opts[k], v)
		}
	}

	_, avals := handshakeApp(t, root, "audit")
	adocs := renderChartDocs(t, "charts/platform/audit", "audit", "officina-audit-collector", avals)
	var cfg string
	for _, d := range docsOfKind(adocs, "ConfigMap") {
		if c, ok := dig(d, "data", "fluent-bit.conf").(string); ok {
			cfg += c
		}
	}
	for _, want := range []string{"Name syslog", "Mode tcp", "Port 6514", "Tag audit.identity-provider", "tls On"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("collector configuration lacks %q", want)
		}
	}
	svcPorts := false
	for _, d := range docsOfKind(adocs, "Service") {
		for _, p := range anyList(dig(d, "spec", "ports")) {
			if fmt.Sprint(p.(map[string]any)["port"]) == "6514" {
				svcPorts = true
			}
		}
	}
	if !svcPorts {
		t.Error("the collector Service has no port 6514")
	}
	policy := false
	for _, d := range docsOfKind(adocs, "NetworkPolicy") {
		for _, in := range anyList(dig(d, "spec", "ingress")) {
			m := in.(map[string]any)
			fromKeycloak := false
			for _, f := range anyList(m["from"]) {
				if strings.Contains(fmt.Sprint(f), "kubernetes.io/metadata.name:keycloak") {
					fromKeycloak = true
				}
			}
			for _, p := range anyList(m["ports"]) {
				if fromKeycloak && fmt.Sprint(p.(map[string]any)["port"]) == "6514" {
					policy = true
				}
			}
		}
	}
	if !policy {
		t.Error("no NetworkPolicy lets the identity provider reach the collector's syslog input")
	}

	tf, err := os.ReadFile("../../../../bootloader/tofu/stage3-foundation/root-app.tf")
	if err != nil || !strings.Contains(string(tf), "caCertificate = var.lab_ca_certificate") {
		t.Errorf("the root application does not receive the lab CA certificate: %v", err)
	}
}

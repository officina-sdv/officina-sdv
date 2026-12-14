// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	yamlv3 "go.yaml.in/yaml/v3"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/loader"
	"helm.sh/helm/v4/pkg/engine"
)

const harborTLSChart = "../../tofu/stage3-foundation/charts/harbor-tls"

func renderHarborTLS(t *testing.T) []map[string]any {
	t.Helper()
	ch, err := loader.Load(harborTLSChart)
	if err != nil {
		t.Fatal(err)
	}
	vals := map[string]any{
		"dnsZone":          "lab1.example.org",
		"release":          "officina-harbor",
		"issuer":           "officina-lab-ca",
		"labCACertificate": "-----BEGIN CERTIFICATE-----\nlab-ca\n-----END CERTIFICATE-----\n",
	}
	rv, err := util.ToRenderValues(ch, vals, common.ReleaseOptions{Name: "harbor-tls", Namespace: "harbor", IsInstall: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := engine.Render(ch, rv)
	if err != nil {
		t.Fatal(err)
	}
	var docs []map[string]any
	for _, m := range out {
		dec := yamlv3.NewDecoder(strings.NewReader(m))
		for {
			var d map[string]any
			if err := dec.Decode(&d); err != nil {
				break
			}
			if d != nil {
				docs = append(docs, d)
			}
		}
	}
	return docs
}

func field(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, _ := cur.(map[string]any)
		cur = mm[k]
	}
	return cur
}

func strList(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// In-cluster clients reach Harbor at its Service, not through the gateway,
// so Harbor serves TLS itself: each component gets a certificate from the
// lab CA (cert-manager), core's also for harbor.<zone>, and the gateway
// re-encrypts to core and portal, verifying them with the lab CA.
func TestHarborServesTLSWithLabCACertificates(t *testing.T) {
	docs := renderHarborTLS(t)
	certs := map[string]map[string]any{}
	var policies []map[string]any
	var ca map[string]any
	for _, d := range docs {
		switch d["kind"] {
		case "Certificate":
			certs[field(d, "spec", "secretName").(string)] = d
		case "BackendTLSPolicy":
			policies = append(policies, d)
		case "ConfigMap":
			ca = d
		}
	}
	for _, c := range []string{"core", "jobservice", "registry", "portal", "trivy"} {
		cert, ok := certs["officina-harbor-"+c+"-tls"]
		if !ok {
			t.Errorf("no Certificate for Harbor %s (Secret officina-harbor-%s-tls)", c, c)
			continue
		}
		if field(cert, "spec", "issuerRef", "kind") != "ClusterIssuer" || field(cert, "spec", "issuerRef", "name") != "officina-lab-ca" {
			t.Errorf("%s: issuer %v", c, field(cert, "spec", "issuerRef"))
		}
		names := strList(field(cert, "spec", "dnsNames"))
		for _, want := range []string{"officina-harbor-" + c, "officina-harbor-" + c + ".harbor.svc"} {
			if !slices.Contains(names, want) {
				t.Errorf("%s: dnsNames %v lack %s", c, names, want)
			}
		}
		if c == "core" {
			for _, want := range []string{"harbor.lab1.example.org", "localhost"} {
				if !slices.Contains(names, want) {
					t.Errorf("core: dnsNames %v lack %s", names, want)
				}
			}
			if !slices.Contains(strList(field(cert, "spec", "ipAddresses")), "127.0.0.1") {
				t.Error("core: no 127.0.0.1")
			}
		}
	}
	if ca == nil || !strings.Contains(field(ca, "data", "ca.crt").(string), "lab-ca") {
		t.Fatalf("no ConfigMap with the lab CA: %v", ca)
	}
	caName := field(ca, "metadata", "name")
	targets := map[string]bool{}
	for _, p := range policies {
		if p["apiVersion"] != "gateway.networking.k8s.io/v1" {
			t.Errorf("BackendTLSPolicy %v", p["apiVersion"])
		}
		for _, r := range field(p, "spec", "targetRefs").([]any) {
			svc := field(r.(map[string]any), "name").(string)
			targets[svc] = true
			if field(p, "spec", "validation", "hostname") != svc+".harbor.svc" {
				t.Errorf("%s: hostname %v", svc, field(p, "spec", "validation", "hostname"))
			}
		}
		refs := field(p, "spec", "validation", "caCertificateRefs").([]any)
		if len(refs) != 1 || field(refs[0].(map[string]any), "kind") != "ConfigMap" || field(refs[0].(map[string]any), "name") != caName {
			t.Errorf("CA refs %v", refs)
		}
	}
	for _, svc := range []string{"officina-harbor-core", "officina-harbor-portal"} {
		if !targets[svc] {
			t.Errorf("no BackendTLSPolicy for %s", svc)
		}
	}
}

// Stage 3 installs the certificates before Harbor, turns on Harbor's
// internal TLS from their Secrets, sends the gateway's traffic to the TLS
// ports, and lets the in-cluster clients' namespaces reach core directly.
func TestStage3InstallsHarborWithInternalTLS(t *testing.T) {
	data, err := os.ReadFile("../../tofu/stage3-foundation/harbor.tf")
	if err != nil {
		t.Fatal(err)
	}
	tf := string(data)
	for _, want := range []string{
		`chart     = "${path.module}/charts/harbor-tls"`,
		`depends_on = [helm_release.harbor_tls]`,
		`certSource = "secret"`,
		`core       = { secretName = "officina-harbor-core-tls" }`,
		`jobservice = { secretName = "officina-harbor-jobservice-tls" }`,
		`registry   = { secretName = "officina-harbor-registry-tls" }`,
		`portal     = { secretName = "officina-harbor-portal-tls" }`,
		`trivy      = { secretName = "officina-harbor-trivy-tls" }`,
		`podPort        = 8443`,
		`from_namespaces = ["kyverno", "officina-handshake", "officina-workflows"]`,
		`{ port = 5443 }`,
	} {
		if !strings.Contains(tf, want) {
			t.Errorf("harbor.tf lacks %s", want)
		}
	}
}

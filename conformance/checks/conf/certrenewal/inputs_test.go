// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package certrenewal

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

// The scenario's inputs are the names of the conformance chart, never run
// options.
func TestScenarioUsesTheConformanceChartNames(t *testing.T) {
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "officina-conformance", Name: "conf-renewal-tls"},
		Data: map[string][]byte{"tls.crt": certPEM(t, 9)}}
	k := labkittest.Kube(sec)
	env := &checks.Env{RunID: "01M6", Lab: checks.Lab{DNSZone: "lab1.example.org"},
		Options: map[string]string{"cert-renewal-issuer": "other-issuer", "cert-renewal-host": "other.example.org"}}
	s := NewLabSource(env, k)
	if s.Issuer != "officina-conformance-ca" || s.Host != "conf-renewal.lab1.example.org" ||
		s.Namespace != "officina-conformance" || s.Name != "conf-renewal" || s.Secret != "conf-renewal-tls" {
		t.Fatalf("source %+v", s)
	}
	if _, err := s.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err := k.Dynamic.Resource(labkit.CertificateGVR).Namespace("officina-conformance").Get(context.Background(), "conf-renewal", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := c.Object["spec"].(map[string]any)
	issuer, _ := spec["issuerRef"].(map[string]any)
	names, _ := spec["dnsNames"].([]any)
	if spec["secretName"] != "conf-renewal-tls" || issuer["name"] != "officina-conformance-ca" || issuer["kind"] != "ClusterIssuer" ||
		len(names) != 1 || names[0] != "conf-renewal.lab1.example.org" || spec["duration"] != "1h" {
		t.Errorf("certificate spec %v", spec)
	}
}

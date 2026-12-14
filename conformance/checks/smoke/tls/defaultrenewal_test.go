// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

// A Certificate without renewBefore, renewBeforePercentage or renewal is
// renewed by cert-manager at its default, two thirds through the lifetime,
// that is with a third of it left: the check accepts it as renewing at a
// third remaining (the upstream charts' Certificates, such as Kueue's, set
// none of them). A Certificate that sets any of them is judged by
// renewBeforePercentage as before.
func TestCertificateWithoutRenewalSettingRenewsAtTheDefault(t *testing.T) {
	ready := map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}
	objs := []runtime.Object{
		labkittest.Object("cert-manager.io/v1", "Certificate", "kueue-system", "kueue-serving-cert", map[string]any{
			"spec": map[string]any{"secretName": "kueue-webhook-server-cert"}, "status": ready}),
		labkittest.Object("cert-manager.io/v1", "Certificate", "x", "renew-before", map[string]any{
			"spec": map[string]any{"renewBefore": "720h"}, "status": ready}),
		labkittest.Object("cert-manager.io/v1", "Certificate", "x", "renewal-disabled", map[string]any{
			"spec": map[string]any{"renewal": map[string]any{"policy": "Disabled"}}, "status": ready}),
		labkittest.Object("cert-manager.io/v1", "Certificate", "x", "percentage", map[string]any{
			"spec": map[string]any{"renewBeforePercentage": int64(33)}, "status": ready}),
	}
	certs, err := kubeCluster{labkittest.Kube(objs...)}.Certificates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"kueue-system/kueue-serving-cert": true, "x/renew-before": false, "x/renewal-disabled": false, "x/percentage": false}
	if len(certs) != len(want) {
		t.Fatalf("certs %+v", certs)
	}
	for _, c := range certs {
		if c.DefaultRenewal != want[c.Name] {
			t.Errorf("%s: default renewal %t, want %t", c.Name, c.DefaultRenewal, want[c.Name])
		}
	}

	l := newLab(t)
	l.cluster.certs = certs
	rep := l.evaluate(t)
	if rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s, want fail for the two Certificates with another renewal setting: %v", rep.Verdict, rep.Observations)
	}
	got := strings.Join(rep.Observations, "\n")
	for _, name := range []string{"x/renew-before", "x/renewal-disabled"} {
		if !strings.Contains(got, "Certificate "+name+" ") {
			t.Errorf("%s not reported: %v", name, rep.Observations)
		}
	}
	for _, name := range []string{"kueue-system/kueue-serving-cert", "x/percentage"} {
		if strings.Contains(got, "Certificate "+name+" ") {
			t.Errorf("%s reported: %v", name, rep.Observations)
		}
	}

	l = newLab(t)
	l.cluster.certs = []Certificate{{Name: "kueue-system/kueue-serving-cert", DefaultRenewal: true, Ready: true}}
	if rep := l.evaluate(t); rep.Verdict != checks.Pass {
		t.Errorf("a ready Certificate at cert-manager's default renewal: verdict %s, %v", rep.Verdict, rep.Observations)
	}
}

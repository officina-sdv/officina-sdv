// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package netpol

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

type testSource struct {
	KubeSource
	allowed, denied ProbeResult
}

func (t testSource) Probe(_ context.Context, port int) (ProbeResult, error) {
	if port == AllowedPort {
		return t.allowed, nil
	}
	return t.denied, nil
}

func denyAll(ns string) []runtime.Object {
	return []runtime.Object{
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "default-deny-ingress"},
			Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}}},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "default-deny-egress"},
			Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}}},
	}
}

func lab(skip string) []runtime.Object {
	var objs []runtime.Object
	for _, ns := range Namespaces {
		objs = append(objs, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
		if ns != skip {
			objs = append(objs, denyAll(ns)...)
		}
	}
	return objs
}

func evaluate(t *testing.T, objs []runtime.Object, allowed, denied ProbeResult) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), testSource{KubeSource{labkittest.Kube(objs...)}, allowed, denied})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

var (
	ok      = ProbeResult{Port: AllowedPort, Connected: true}
	timeout = ProbeResult{Port: DeniedPort, TimedOut: true}
)

func TestDefaultDenyEverywherePasses(t *testing.T) {
	rep := evaluate(t, lab(""), ok, timeout)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if ns := rep.Details["namespaces"].([]Namespace); len(ns) != len(Namespaces) || ns[0].PolicyDigest == "" {
		t.Errorf("namespaces = %+v", ns)
	}
}

func TestNetpolFailures(t *testing.T) {
	extra := append(lab(""), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "rogue"}})
	allowAll := lab("keycloak")
	allowAll = append(allowAll, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "keycloak", Name: "allow"},
		Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{}}, Egress: []networkingv1.NetworkPolicyEgressRule{{}}}})
	cases := map[string]struct {
		objs            []runtime.Object
		allowed, denied ProbeResult
		want            string
	}{
		"missing policies":   {lab("harbor"), ok, timeout, "harbor has no default-deny ingress"},
		"extra namespace":    {extra, ok, timeout, "rogue has no default-deny egress"},
		"allow-all policy":   {allowAll, ok, timeout, "keycloak has no default-deny"},
		"missing namespace":  {lab("")[2:], ok, timeout, "namespace kube-system does not exist"},
		"allowed flow fails": {lab(""), ProbeResult{Port: AllowedPort}, timeout, "allowed probe flow"},
		"denied flow open":   {lab(""), ok, ProbeResult{Port: DeniedPort, Connected: true}, "did not time out"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rep := evaluate(t, c.objs, c.allowed, c.denied)
			if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, observations %v, want %q", rep.Verdict, rep.Observations, c.want)
			}
		})
	}
}

func TestSelectivePolicyIsNotDefaultDeny(t *testing.T) {
	p := networkingv1.NetworkPolicy{Spec: networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "x"}},
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
	}}
	if DefaultDeny(p, networkingv1.PolicyTypeIngress) {
		t.Error("a policy selecting some pods counted as default-deny")
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

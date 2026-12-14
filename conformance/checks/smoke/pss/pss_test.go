// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package pss

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

const repoRoot = "../../../.."

func ns(name, level string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{enforceLabel: level}}}
}

func labObjects() []runtime.Object {
	ds := pod("cilium-abcde", "node1", privilegedSpec(), owner("DaemonSet", "cilium"))
	coredns := pod("coredns-6d4b-xyz", "node2", restrictedSpec(), owner("ReplicaSet", "coredns-6d4b"))
	yes := true
	return []runtime.Object{
		ns("kube-system", "privileged"), ns("local-path-storage", "privileged"), ns("rook-ceph", "privileged"),
		ns("default", "restricted"), ns("harbor", "restricted"),
		&ds, &coredns,
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns-6d4b",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "coredns", Controller: &yes}}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node1", Labels: map[string]string{poolLabel: "platform"}}},
	}
}

func evaluate(t *testing.T, objs ...runtime.Object) checks.Report {
	t.Helper()
	exc, err := labkit.LoadBootstrapExceptions(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Evaluate(context.Background(), &KubeSource{Kube: labkittest.Kube(objs...)}, exc)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestRestrictedLabPasses(t *testing.T) {
	rep := evaluate(t, labObjects()...)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	var ks NamespaceDetail
	for _, d := range rep.Details["namespaces"].([]NamespaceDetail) {
		if d.Name == "kube-system" {
			ks = d
		}
	}
	if !ks.Exception || len(ks.UndeclaredPods) != 1 || ks.UndeclaredPods[0].Pod != "coredns-6d4b-xyz" {
		t.Errorf("kube-system = %+v", ks)
	}
}

func TestPSSFailures(t *testing.T) {
	rogue := pod("rogue-1", "node1", privilegedSpec())
	cases := map[string]struct {
		objs []runtime.Object
		want string
	}{
		"baseline namespace":        {append(labObjects(), ns("argocd", "baseline")), `argocd enforces "baseline"`},
		"exception level differs":   {append(labObjects()[1:], ns("kube-system", "baseline")), `kube-system enforces "baseline", want its listed level "privileged"`},
		"missing exception ns":      {labObjects()[1:], "exception namespace kube-system does not exist"},
		"undeclared privileged pod": {append(labObjects(), &rogue), "rogue-1 matches no declared component"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rep := evaluate(t, c.objs...)
			if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, observations %v, want %q", rep.Verdict, rep.Observations, c.want)
			}
		})
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{RepoRoot: repoRoot}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

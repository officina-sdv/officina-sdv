// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package foundationonly

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

func labels(component, stage string) map[string]string {
	return map[string]string{labkit.LabelInstalledBy: labkit.InstalledByValue, labkit.LabelComponent: component, labkit.LabelStage: stage}
}

func deployment(ns, name, component, stage string) *appsv1.Deployment {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels(component, stage)}}
}

func foundation() []runtime.Object {
	objs := []runtime.Object{
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium", Labels: labels("cilium", "stage1")}},
		deployment("kube-system", "cilium-operator", "cilium", "stage1"),
		deployment("kube-system", "coredns", "coredns", "stage1"),
		deployment("kube-system", "metrics-server", "metrics-server", "stage1"),
		deployment("local-path-storage", "local-path-provisioner", "local-path-provisioner", "stage2"),
		deployment("cert-manager", "cert-manager", "cert-manager", "stage2"),
		&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: "openbao", Name: "openbao", Labels: labels("openbao", "stage3")}},
		deployment("harbor", "harbor-core", "harbor", "stage3"),
		deployment("external-secrets", "external-secrets", "external-secrets", "stage3"),
		deployment("argocd", "argocd-server", "argocd", "stage3"),
		deployment("officina-sweeper", "officina-sweeper", "officina-sweeper", "stage3"),
		// Not labelled: installed by GitOps.
		deployment("keycloak", "keycloak", "", ""),
	}
	objs[len(objs)-1].(*appsv1.Deployment).Labels = map[string]string{"app": "keycloak"}
	root := labkittest.Object("argoproj.io/v1alpha1", "Application", "argocd", "officina-sdv", nil)
	root.SetLabels(labels("officina-sdv", "stage3"))
	return append(objs, root)
}

func evaluate(t *testing.T, objs ...runtime.Object) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), kubeSource{labkittest.Kube(objs...)})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestFoundationOnlyPasses(t *testing.T) {
	rep := evaluate(t, foundation()...)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if got := rep.Details["components"].([]Component); len(got) != len(Allowed) {
		t.Errorf("components = %v", got)
	}
}

func TestExtraComponentFails(t *testing.T) {
	rep := evaluate(t, append(foundation(), deployment("keycloak", "keycloak-operator", "keycloak", "stage3"))...)
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "keycloak (stage3) is installed by the infrastructure layer") {
		t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
	}
}

func TestMissingComponentFails(t *testing.T) {
	objs := foundation()
	rep := evaluate(t, objs[1:]...) // cilium DaemonSet dropped, operator remains
	if rep.Verdict != checks.Pass {
		t.Fatalf("cilium is still present through its operator: %v", rep.Observations)
	}
	rep = evaluate(t, append(objs[:3:3], objs[4:]...)...) // metrics-server dropped
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "metrics-server (stage1) is not installed") {
		t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
	}
}

func TestWrongStageOrMissingLabelsFail(t *testing.T) {
	bad := deployment("cert-manager", "cert-manager-webhook", "cert-manager", "stage3")
	noComponent := deployment("harbor", "harbor-jobservice", "", "stage3")
	for name, o := range map[string]runtime.Object{"wrong stage": bad, "no component": noComponent} {
		if rep := evaluate(t, append(foundation(), o)...); rep.Verdict != checks.Fail {
			t.Errorf("%s: verdict %s, want fail", name, rep.Verdict)
		}
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package pss

import (
	"context"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

// warningSource answers the restricted dry-run of some namespaces with
// warnings, as the API server does for pods that would not meet restricted.
type warningSource struct {
	*KubeSource
	warnings map[string][]string
}

func (s warningSource) DryRunRestricted(_ context.Context, ns string) ([]string, error) {
	return s.warnings[ns], nil
}

// kindNamespaces are the namespaces an existing kind cluster creates itself,
// without Pod Security labels.
func kindNamespaces() []runtime.Object {
	var out []runtime.Object
	for _, n := range []string{"default", "kube-node-lease", "kube-public", "kube-system"} {
		out = append(out, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}})
	}
	return out
}

// kindLab is the lab's own namespaces on an existing cluster plus kind's.
func kindLab() []runtime.Object {
	var out []runtime.Object
	for _, o := range labObjects() {
		if n, ok := o.(*corev1.Namespace); ok && (n.Name == "kube-system" || n.Name == "default") {
			continue
		}
		out = append(out, o)
	}
	return append(out, kindNamespaces()...)
}

func evaluateLab(t *testing.T, src Source, lab checks.Lab) checks.Report {
	t.Helper()
	exc, err := labkit.LoadBootstrapExceptions(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := EvaluateLab(context.Background(), src, exc, lab)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

var existing = checks.Lab{Name: "lab0", Target: checks.TargetKind}

// On an existing cluster the labels of the cluster's own namespaces are the
// cluster's, not the lab's: that part is reported as not applicable, and the
// rest decides.
func TestExistingClusterNamespaceLabelsAreNotApplicable(t *testing.T) {
	rep := evaluateLab(t, &KubeSource{Kube: labkittest.Kube(kindLab()...)}, existing)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	want := []checks.NotApplicablePart{{Part: PartClusterNamespaceLabels, Reason: checks.ReasonExistingCluster}}
	if !reflect.DeepEqual(rep.Details["notApplicable"], want) {
		t.Errorf("notApplicable %v, want %v", rep.Details["notApplicable"], want)
	}

	// On servers the same namespaces fail as before.
	if rep := evaluateLab(t, &KubeSource{Kube: labkittest.Kube(kindLab()...)}, checks.Lab{Target: checks.TargetServers}); rep.Verdict != checks.Fail {
		t.Errorf("servers: verdict %s with unlabelled namespaces, want fail", rep.Verdict)
	}
}

// What still applies on an existing cluster: the lab's own namespaces enforce
// restricted, and no pod in the cluster's unlabelled namespaces would fail
// restricted.
func TestExistingClusterRemainingPartsDecide(t *testing.T) {
	objs := append(kindLab(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "argocd"}})
	rep := evaluateLab(t, &KubeSource{Kube: labkittest.Kube(objs...)}, existing)
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), `argocd enforces ""`) {
		t.Errorf("a lab namespace without the label: verdict %s, %v", rep.Verdict, rep.Observations)
	}

	src := warningSource{&KubeSource{Kube: labkittest.Kube(kindLab()...)},
		map[string][]string{"default": {`existing pods in namespace "default" violate the new PodSecurity enforce level "restricted:latest"`}}}
	rep = evaluateLab(t, src, existing)
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "default: ") {
		t.Errorf("a pod in default that fails restricted: verdict %s, %v", rep.Verdict, rep.Observations)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package signatures

import (
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// kindLab is the signed lab of lab() on an existing cluster: the static
// control-plane pods run images of the locked kind node image, which are
// neither mirrored nor signed.
func kindLab(t *testing.T) (*fakeSource, Input) {
	t.Helper()
	f, in := lab(t)
	in.ExistingCluster = true
	var pods []corev1.Pod
	for _, p := range f.pods {
		if p.Name != "etcd-node1" && p.Name != "helm-install-rke2-runtimeclasses-x" {
			pods = append(pods, p)
		}
	}
	for _, n := range []string{"etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler"} {
		pods = append(pods, runningPod("kube-system", n+"-officina-lab0-control-plane", "registry.k8s.io/"+n, digest('9'), corev1.PodRunning))
	}
	f.pods = pods
	return f, in
}

func TestExistingClusterStaticControlPlaneIsNotApplicable(t *testing.T) {
	f, in := kindLab(t)
	rep := evaluate(t, f, in)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	want := []checks.NotApplicablePart{{Part: "static-control-plane", Reason: checks.ReasonExistingCluster}}
	if !reflect.DeepEqual(rep.Details["notApplicable"], want) {
		t.Errorf("notApplicable %v, want %v", rep.Details["notApplicable"], want)
	}
}

// Every other pod is still judged: an unsigned platform image fails.
func TestExistingClusterOtherImagesStillChecked(t *testing.T) {
	f, in := kindLab(t)
	f.signed[mirror+"/keycloak@"+digest('5')] = false
	if rep := evaluate(t, f, in); rep.Verdict != checks.Fail {
		t.Errorf("verdict %s with an unsigned platform image, want fail", rep.Verdict)
	}
	// A pod that only looks like a static control-plane pod outside
	// kube-system is not exempt.
	f, in = kindLab(t)
	f.pods = append(f.pods, runningPod("keycloak", "kube-apiserver-fake", "registry.k8s.io/kube-apiserver", digest('8'), corev1.PodRunning))
	if rep := evaluate(t, f, in); rep.Verdict != checks.Fail {
		t.Errorf("verdict %s with an unsigned image outside kube-system, want fail", rep.Verdict)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package netpol

import (
	"context"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

var existing = checks.Lab{Name: "lab0", Target: checks.TargetKind}

func evaluateLab(t *testing.T, objs []runtime.Object, lab checks.Lab) checks.Report {
	t.Helper()
	rep, err := EvaluateLab(context.Background(), testSource{KubeSource{labkittest.Kube(objs...)}, ok, timeout}, lab)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// On an existing cluster kube-system belongs to the cluster: its missing
// default-deny is reported as not applicable and the rest decides.
func TestExistingClusterKubeSystemIsNotApplicable(t *testing.T) {
	rep := evaluateLab(t, lab("kube-system"), existing)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	want := []checks.NotApplicablePart{{Part: PartKubeSystem, Reason: checks.ReasonExistingCluster}}
	if !reflect.DeepEqual(rep.Details["notApplicable"], want) {
		t.Errorf("notApplicable %v, want %v", rep.Details["notApplicable"], want)
	}

	// On servers the same namespace still fails.
	rep = evaluateLab(t, lab("kube-system"), checks.Lab{Target: checks.TargetServers})
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "kube-system has no default-deny") {
		t.Errorf("servers: verdict %s, %v", rep.Verdict, rep.Observations)
	}
	if _, ok := rep.Details["notApplicable"]; ok {
		t.Errorf("servers: notApplicable reported: %v", rep.Details["notApplicable"])
	}
}

// The sweeper's namespace is expected only while the lock has its image, as
// smoke.foundation-only decides.
func TestSweeperNamespaceOnlyWhenLocked(t *testing.T) {
	var objs []runtime.Object
	for _, o := range lab("") {
		if ns, ok := o.(*corev1.Namespace); ok && ns.Name == "officina-sweeper" {
			continue
		}
		if p, ok := o.(*networkingv1.NetworkPolicy); ok && p.Namespace == "officina-sweeper" {
			continue
		}
		objs = append(objs, o)
	}
	src := testSource{KubeSource{labkittest.Kube(objs...)}, ok, timeout}
	rep, err := EvaluateWith(context.Background(), src, existing, Options{SweeperLocked: false})
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("sweeper not locked: verdict %s err %v: %v", rep.Verdict, err, rep.Observations)
	}
	rep, _ = EvaluateWith(context.Background(), src, existing, Options{SweeperLocked: true})
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "officina-sweeper does not exist") {
		t.Fatalf("sweeper locked: verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

// Only kube-system is exempt: the other namespaces, product or not, still
// need their default-deny on an existing cluster.
func TestExistingClusterOtherNamespacesStillFail(t *testing.T) {
	for _, ns := range []string{"default", "kube-public", "officina-smoke", "harbor"} {
		rep := evaluateLab(t, lab(ns), existing)
		if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), ns+" has no default-deny") {
			t.Errorf("%s: verdict %s, %v", ns, rep.Verdict, rep.Observations)
		}
	}
}

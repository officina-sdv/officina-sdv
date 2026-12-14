// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// comparedWith records the source Argo CD last compared the Application
// with (status.sync.comparedTo.source).
func comparedWith(u *unstructured.Unstructured, source map[string]any) *unstructured.Unstructured {
	_ = unstructured.SetNestedField(u.Object, runtime.DeepCopyJSONValue(source), "status", "sync", "comparedTo", "source")
	return u
}

// A lab whose Git revision does not change between two runs keeps its
// Applications Synced and Healthy at that revision, with the earlier run's
// operation Succeeded at it, while the root application gives a child new
// values (a new handshake image, for example). Until Argo CD compares the
// child with them, nothing in its sync or health status shows that a sync
// with hooks is about to run. Stage 4 does not report the applications
// reconciled while an Application's spec holds another source than the one
// Argo CD last compared it with, and names it.
func TestStage4WaitsUntilArgoCDComparedTheCurrentValues(t *testing.T) {
	oldValues, newValues := chartSource("sha256:"+strings.Repeat("a", 64)), chartSource("sha256:"+strings.Repeat("b", 64))
	stale := func() *unstructured.Unstructured {
		u := withOperation(application("handshake", "Synced", "Healthy", gitRev), "Succeeded", gitRev)
		return comparedWith(withSource(u, newValues, oldValues), oldValues)
	}
	dyn := gitopsCluster(application("officina-sdv", "Synced", "Healthy", gitRev), stale(), cephCluster("rook-ceph", "HEALTH_OK"))
	err := newStage4(dyn).Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}})
	if err == nil || !strings.Contains(err.Error(), "handshake (") || !strings.Contains(err.Error(), "not compared") {
		t.Fatalf("%v, want stage 4 to wait for handshake, whose current values Argo CD has not compared yet", err)
	}

	// Once Argo CD compared the new values (and, here, synced them), the
	// run goes on.
	dyn = gitopsCluster(application("officina-sdv", "Synced", "Healthy", gitRev), stale(), cephCluster("rook-ceph", "HEALTH_OK"))
	lists := 0
	dyn.PrependReactor("list", "applications", func(k8stesting.Action) (bool, runtime.Object, error) {
		lists++
		if lists != 3 {
			return false, nil, nil
		}
		u, err := dyn.Tracker().Get(appGVR, "argocd", "handshake")
		if err != nil {
			t.Fatal(err)
		}
		a := comparedWith(u.(*unstructured.Unstructured).DeepCopy(), newValues)
		if err := dyn.Tracker().Update(appGVR, a, "argocd"); err != nil {
			t.Fatal(err)
		}
		return false, nil, nil
	})
	if err := newStage4(dyn).Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatalf("%v, want the run to go on once Argo CD compared the current values", err)
	}

	// A comparison with the spec's source, written without the spec's empty
	// fields, is the current one.
	spec := runtime.DeepCopyJSONValue(newValues).(map[string]any)
	spec["helm"].(map[string]any)["releaseName"] = ""
	spec["directory"] = map[string]any{}
	current := comparedWith(withSource(application("handshake", "Synced", "Healthy", gitRev), spec, nil), newValues)
	dyn = gitopsCluster(application("officina-sdv", "Synced", "Healthy", gitRev), current, cephCluster("rook-ceph", "HEALTH_OK"))
	if err := newStage4(dyn).Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatalf("%v, want a comparison with the spec's source without its empty fields to count as current", err)
	}
}

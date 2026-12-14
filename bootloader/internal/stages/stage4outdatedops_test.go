// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// chartSource is an Application source with the chart values of one
// handshake image.
func chartSource(digest string) map[string]any {
	return map[string]any{
		"repoURL":        "https://git.lab1.example.org/officina-sdv.git",
		"path":           "charts/platform/handshake",
		"targetRevision": gitRev,
		"helm": map[string]any{"valuesObject": map[string]any{
			"image":     map[string]any{"digest": digest, "path": "officina-handshake"},
			"readiness": map[string]any{"enabled": true, "metadata": map[string]any{}},
		}},
	}
}

// withSource gives an Application its spec source, and its sync operation
// the source Argo CD recorded when the operation started.
func withSource(u *unstructured.Unstructured, spec, operation map[string]any) *unstructured.Unstructured {
	_ = unstructured.SetNestedField(u.Object, runtime.DeepCopyJSONValue(spec), "spec", "source")
	if operation != nil {
		_ = unstructured.SetNestedField(u.Object, runtime.DeepCopyJSONValue(operation), "status", "operationState", "operation", "sync", "source")
	}
	return u
}

// An automated sync operation keeps the source it started with, through
// every retry. When the root application gives a child its new values
// after Argo CD started such an operation at the run's revision (the root
// application moved to the revision first, its values only at the end of
// stage 3), the operation retries the earlier values for as long as it
// runs. Stage 4 ends it, at any attempt of its wait, once the child's spec
// holds other values than the operation, so that Argo CD starts a new
// operation with the current ones; the run then completes.
func TestStage4EndsAnOperationWithValuesOlderThanItsApplication(t *testing.T) {
	oldValues, newValues := chartSource("sha256:"+strings.Repeat("a", 64)), chartSource("sha256:"+strings.Repeat("b", 64))
	dyn := gitopsCluster(
		application("officina-sdv", "Synced", "Healthy", gitRev),
		// The root application has not given the child its new values yet:
		// the operation and the spec still agree.
		withSource(withOperation(application("handshake", "OutOfSync", "Healthy", gitRev), "Running", gitRev), oldValues, oldValues),
		cephCluster("rook-ceph", "HEALTH_OK"),
	)
	lists := 0
	dyn.PrependReactor("list", "applications", func(k8stesting.Action) (bool, runtime.Object, error) {
		lists++
		u, err := dyn.Tracker().Get(appGVR, "argocd", "handshake")
		if err != nil {
			t.Fatal(err)
		}
		a := u.(*unstructured.Unstructured).DeepCopy()
		phase, _, _ := unstructured.NestedString(a.Object, "status", "operationState", "phase")
		switch {
		case lists == 3:
			// The root application renders the child with the new values.
			_ = unstructured.SetNestedField(a.Object, runtime.DeepCopyJSONValue(newValues), "spec", "source")
		case phase == "Terminating":
			// Argo CD ends the operation and starts one with the spec's
			// current source, which succeeds.
			spec, _, _ := unstructured.NestedMap(a.Object, "spec", "source")
			_ = unstructured.SetNestedField(a.Object, spec, "status", "operationState", "operation", "sync", "source")
			_ = unstructured.SetNestedField(a.Object, "Succeeded", "status", "operationState", "phase")
			_ = unstructured.SetNestedField(a.Object, "Synced", "status", "sync", "status")
		default:
			return false, nil, nil
		}
		if err := dyn.Tracker().Update(appGVR, a, "argocd"); err != nil {
			t.Fatal(err)
		}
		return false, nil, nil
	})
	var out bytes.Buffer
	s4 := newStage4(dyn)
	s4.Log = slog.New(slog.NewTextHandler(&out, nil))
	if err := s4.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatalf("%v, want the run to complete once the operation with the earlier values was ended", err)
	}
	ended := 0
	for _, a := range dyn.Actions() {
		if a.GetVerb() == "patch" {
			ended++
			if p, ok := a.(k8stesting.PatchAction); !ok || p.GetName() != "handshake" || !strings.Contains(string(p.GetPatch()), `"Terminating"`) {
				t.Errorf("unexpected patch %v", a)
			}
		}
	}
	if ended != 1 {
		t.Errorf("%d operations ended, want exactly the one of handshake", ended)
	}
	if log := out.String(); !strings.Contains(log, "application=handshake") || !strings.Contains(log, "values") {
		t.Errorf("the output does not report the ended operation and why:\n%s", log)
	}
}

// An operation whose source is the spec's (Argo CD writes it without the
// empty fields that the spec may carry), an operation without a recorded
// source, and an operation that is not running are left alone; a running
// operation of a multi-source Application with other sources is ended.
func TestStage4KeepsAnOperationWithTheCurrentValues(t *testing.T) {
	values := chartSource("sha256:" + strings.Repeat("c", 64))
	spec := runtime.DeepCopyJSONValue(values).(map[string]any)
	spec["helm"].(map[string]any)["releaseName"] = ""
	spec["helm"].(map[string]any)["skipCrds"] = false
	spec["helm"].(map[string]any)["parameters"] = []any{}
	spec["directory"] = map[string]any{}
	oldOther := chartSource("sha256:" + strings.Repeat("d", 64))
	multi := application("multi", "OutOfSync", "Healthy", gitRev)
	_ = unstructured.SetNestedSlice(multi.Object, []any{runtime.DeepCopyJSONValue(values)}, "spec", "sources")
	_ = unstructured.SetNestedSlice(multi.Object, []any{runtime.DeepCopyJSONValue(oldOther)}, "status", "operationState", "operation", "sync", "sources")
	dyn := gitopsCluster(
		application("officina-sdv", "Synced", "Healthy", gitRev),
		withSource(withOperation(application("current", "Synced", "Healthy", gitRev), "Running", gitRev), spec, values),
		withSource(withOperation(application("nosource", "Synced", "Healthy", gitRev), "Running", gitRev), values, nil),
		withSource(withOperation(application("failed", "Synced", "Healthy", gitRev), "Failed", gitRev), values, oldOther),
		withOperation(multi, "Running", gitRev),
		cephCluster("rook-ceph", "HEALTH_OK"),
	)
	if err := newStage4(dyn).Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err == nil {
		t.Fatal("the run completed with running and failed operations at the revision")
	}
	for name, want := range map[string]string{"current": "Running", "nosource": "Running", "failed": "Failed", "multi": "Terminating"} {
		u, err := dyn.Resource(appGVR).Namespace("argocd").Get(context.Background(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got, _, _ := unstructured.NestedString(u.Object, "status", "operationState", "phase"); got != want {
			t.Errorf("%s: operation phase %q, want %q", name, got, want)
		}
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

// A sync is asked for through the Application's operation field, as the
// Argo CD CLI does, and waited for until its operation ends.
func TestSyncApplication(t *testing.T) {
	app := labkittest.Object("argoproj.io/v1alpha1", "Application", "argocd", "handshake", nil)
	k := labkittest.Kube(app)
	dyn := k.Dynamic.(*dynamicfake.FakeDynamicClient)
	var patch map[string]any
	dyn.PrependReactor("patch", "applications", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if err := json.Unmarshal(a.(k8stesting.PatchAction).GetPatch(), &patch); err != nil {
			t.Fatal(err)
		}
		done := labkittest.Object("argoproj.io/v1alpha1", "Application", "argocd", "handshake", map[string]any{
			"status": map[string]any{"operationState": map[string]any{"phase": "Succeeded"}},
		})
		return true, done, dyn.Tracker().Update(labkit.ApplicationGVR, done, "argocd")
	})
	if err := labkit.SyncApplication(context.Background(), k, "handshake", time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	op, _ := patch["operation"].(map[string]any)
	if _, ok := op["sync"]; !ok {
		t.Errorf("patch %v asks for no sync", patch)
	}
}

// A failed sync is an error naming the Application.
func TestSyncApplicationFailure(t *testing.T) {
	app := labkittest.Object("argoproj.io/v1alpha1", "Application", "argocd", "handshake-storage", nil)
	k := labkittest.Kube(app)
	dyn := k.Dynamic.(*dynamicfake.FakeDynamicClient)
	dyn.PrependReactor("patch", "applications", func(a k8stesting.Action) (bool, runtime.Object, error) {
		failed := labkittest.Object("argoproj.io/v1alpha1", "Application", "argocd", "handshake-storage", map[string]any{
			"status": map[string]any{"operationState": map[string]any{"phase": "Failed", "message": "hook failed"}},
		})
		return true, failed, dyn.Tracker().Update(labkit.ApplicationGVR, failed, "argocd")
	})
	err := labkit.SyncApplication(context.Background(), k, "handshake-storage", time.Second, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "handshake-storage") || !strings.Contains(err.Error(), "hook failed") {
		t.Errorf("err %v", err)
	}
}

// The logs of a hook job come from its newest pod.
func TestNewestPodLogs(t *testing.T) {
	old := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "officina-handshake", Name: "sso-old",
		Labels: map[string]string{"app.kubernetes.io/component": "sso"}, CreationTimestamp: metav1.NewTime(time.Unix(100, 0))}}
	newest := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "officina-handshake", Name: "sso-new",
		Labels: map[string]string{"app.kubernetes.io/component": "sso"}, CreationTimestamp: metav1.NewTime(time.Unix(200, 0))}}
	other := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "officina-handshake", Name: "harbor-x",
		Labels: map[string]string{"app.kubernetes.io/component": "harbor"}, CreationTimestamp: metav1.NewTime(time.Unix(300, 0))}}
	k := labkittest.Kube(old, newest, other)
	pod, logs, err := labkit.NewestPodLogs(context.Background(), k, "officina-handshake", "sso")
	if err != nil || pod != "sso-new" || logs == "" {
		t.Errorf("pod %q logs %q err %v", pod, logs, err)
	}
	if _, _, err := labkit.NewestPodLogs(context.Background(), k, "officina-handshake", "rgw"); err == nil {
		t.Error("a job without pods has logs")
	}
}

// The rotation runs as a Workflow from its template, with its scope, and is
// waited for.
func TestSubmitWorkflow(t *testing.T) {
	k := labkittest.Kube()
	dyn := k.Dynamic.(*dynamicfake.FakeDynamicClient)
	var created *unstructured.Unstructured
	dyn.PrependReactor("create", "workflows", func(a k8stesting.Action) (bool, runtime.Object, error) {
		created = a.(k8stesting.CreateAction).GetObject().(*unstructured.Unstructured)
		created.SetName("officina-secret-rotation-abcde")
		_ = unstructured.SetNestedField(created.Object, "Succeeded", "status", "phase")
		return false, nil, nil
	})
	name, err := labkit.SubmitWorkflow(context.Background(), k, "officina-handshake", "officina-secret-rotation",
		map[string]string{"scope": "due"}, time.Second, time.Millisecond)
	if err != nil || name != "officina-secret-rotation-abcde" {
		t.Fatalf("name %q, err %v", name, err)
	}
	ref, _, _ := unstructured.NestedString(created.Object, "spec", "workflowTemplateRef", "name")
	params, _, _ := unstructured.NestedSlice(created.Object, "spec", "arguments", "parameters")
	if ref != "officina-secret-rotation" || len(params) != 1 || params[0].(map[string]any)["value"] != "due" {
		t.Errorf("workflow %v", created.Object)
	}
}

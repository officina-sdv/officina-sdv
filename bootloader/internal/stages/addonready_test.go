// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

var readyCRDs = []string{"ciliumnetworkpolicies.cilium.io", "ciliumclusterwidenetworkpolicies.cilium.io", "ciliumloadbalancerippools.cilium.io", "ciliuml2announcementpolicies.cilium.io"}

func readyAddons() (*fake.Clientset, *dynamicfake.FakeDynamicClient) {
	var objects []runtime.Object
	for _, name := range []string{"cilium-operator", "coredns", "metrics-server"} {
		replicas := int32(2)
		objects = append(objects, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kube-system", Generation: 2}, Spec: appsv1.DeploymentSpec{Replicas: &replicas}, Status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 2, UpdatedReplicas: 2, ReadyReplicas: 2, AvailableReplicas: 2}})
	}
	for _, name := range []string{"cilium", "cilium-envoy"} {
		objects = append(objects, &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kube-system", Generation: 2}, Status: appsv1.DaemonSetStatus{ObservedGeneration: 2, DesiredNumberScheduled: 3, UpdatedNumberScheduled: 3, NumberReady: 3, NumberAvailable: 3}})
	}
	for _, name := range []string{"node1", "node2", "node3"} {
		objects = append(objects, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}})
	}
	var crds []runtime.Object
	for _, name := range readyCRDs {
		crds = append(crds, &unstructured.Unstructured{Object: map[string]any{"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": map[string]any{"name": name}, "status": map[string]any{"conditions": []any{map[string]any{"type": "Established", "status": "True"}}}}})
	}
	return fake.NewClientset(objects...), dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), crds...)
}

func TestAddonReadinessWaitsForOperatorCRDs(t *testing.T) {
	kube, dyn := readyAddons()
	calls := 0
	dyn.PrependReactor("get", "customresourcedefinitions", func(a ktesting.Action) (bool, runtime.Object, error) {
		calls++
		if calls == 1 {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, readyCRDs[0])
		}
		if calls == 2 {
			return true, &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Established", "status": "False"}}}}}, nil
		}
		return false, nil, nil
	})
	if err := stages.WaitAddonsReady(context.Background(), kube, dyn, time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if calls < 6 {
		t.Fatalf("returned before CRDs became established: %d reads", calls)
	}
}

func TestAddonReadinessRejectsIncompleteRollouts(t *testing.T) {
	for _, tc := range []string{"metrics missing", "metrics unready", "old generation", "old replicas", "zero replicas", "daemon unready", "daemon old generation", "daemon zero desired", "node unready", "CRD absent"} {
		t.Run(tc, func(t *testing.T) {
			kube, dyn := readyAddons()
			ctx := context.Background()
			dep, _ := kube.AppsV1().Deployments("kube-system").Get(ctx, "metrics-server", metav1.GetOptions{})
			ds, _ := kube.AppsV1().DaemonSets("kube-system").Get(ctx, "cilium", metav1.GetOptions{})
			switch tc {
			case "metrics missing":
				_ = kube.AppsV1().Deployments("kube-system").Delete(ctx, "metrics-server", metav1.DeleteOptions{})
			case "metrics unready":
				dep.Status.ReadyReplicas = 0
			case "old generation":
				dep.Status.ObservedGeneration = 1
			case "old replicas":
				dep.Status.UpdatedReplicas = 1
			case "zero replicas":
				*dep.Spec.Replicas = 0
			case "daemon unready":
				ds.Status.NumberReady = 2
			case "daemon old generation":
				ds.Status.ObservedGeneration = 1
			case "daemon zero desired":
				ds.Status.DesiredNumberScheduled = 0
			case "node unready":
				_ = kube.CoreV1().Nodes().Delete(ctx, "node3", metav1.DeleteOptions{})
			case "CRD absent":
				_ = dyn.Resource(schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}).Delete(ctx, readyCRDs[2], metav1.DeleteOptions{})
			}
			if tc != "metrics missing" {
				_, _ = kube.AppsV1().Deployments("kube-system").Update(ctx, dep, metav1.UpdateOptions{})
			}
			_, _ = kube.AppsV1().DaemonSets("kube-system").Update(ctx, ds, metav1.UpdateOptions{})
			err := stages.WaitAddonsReady(ctx, kube, dyn, 10*time.Millisecond, time.Millisecond)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("incomplete rollout accepted or wrong error: %v", err)
			}
			if !strings.Contains(err.Error(), "ready") {
				t.Fatalf("no readiness diagnostic: %v", err)
			}
		})
	}
}

func TestAddonReadinessCancellationAndForbidden(t *testing.T) {
	kube, dyn := readyAddons()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := stages.WaitAddonsReady(ctx, kube, dyn, time.Second, time.Millisecond); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	if len(kube.Actions())+len(dyn.Actions()) != 0 {
		t.Fatal("queried after cancellation")
	}
	denied := apierrors.NewForbidden(schema.GroupResource{Resource: "customresourcedefinitions"}, readyCRDs[0], errors.New("denied"))
	dyn.PrependReactor("get", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) { return true, nil, denied })
	if err := stages.WaitAddonsReady(context.Background(), kube, dyn, time.Second, time.Millisecond); !apierrors.IsForbidden(err) {
		t.Fatalf("forbidden: %v", err)
	}
	if len(dyn.Actions()) != 1 {
		t.Fatal("retried authorization failure")
	}
}

func TestExistingClusterStage1ReadinessBlocksCompletion(t *testing.T) {
	f := newExistingClusterFixture(t)
	blocked := errors.New("metrics-server not ready")
	called := false
	f.stage.Ready = func(ctx context.Context, kube kubernetes.Interface, cred *identity.Credential) error {
		called = true
		if len(f.applier.applied) != 4 || kube != f.run || cred != f.cred {
			t.Fatal("readiness ran before add-ons or with another identity")
		}
		return blocked
	}
	if err := f.stage.Apply(context.Background()); !errors.Is(err, blocked) {
		t.Fatalf("stage continued: %v", err)
	}
	if !called || len(f.applier.applied) != 4 {
		t.Fatal("dependent writes occurred or readiness skipped")
	}
	f.stage.Ready = nil
	if err := f.stage.Apply(context.Background()); err == nil {
		t.Fatal("missing readiness accepted")
	}
}

func TestAddonReadinessCancelsInFlightRequest(t *testing.T) {
	started := make(chan struct{})
	finished := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(finished)
	}))
	defer server.Close()
	dyn, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	kube, _ := readyAddons()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- stages.WaitAddonsReady(ctx, kube, dyn, time.Second, time.Millisecond) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("readiness request never started")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("in-flight cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight request ignored cancellation")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("HTTP request context remained active")
	}
}

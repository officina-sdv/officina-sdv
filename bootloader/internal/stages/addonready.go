// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// These APIs are created asynchronously by the Cilium operator and consumed
// by the subsequent infrastructure stages and their network policies.
var addonCRDs = []string{
	"ciliumnetworkpolicies.cilium.io",
	"ciliumclusterwidenetworkpolicies.cilium.io",
	"ciliumloadbalancerippools.cilium.io",
	"ciliuml2announcementpolicies.cilium.io",
}

// WaitAddonsReady gates dependent stages on established Cilium APIs and the
// current add-on rollouts. One deadline includes all requests and polling;
// missing resources are expected on first install, permission errors are not.
// The existing-cluster path includes kind's single etcd member, so it does
// not use the three-member RKE2 readiness condition.
func WaitAddonsReady(ctx context.Context, kube kubernetes.Interface, dyn dynamic.Interface, timeout, interval time.Duration) error {
	if timeout <= 0 {
		timeout = defaultReadyTimeout
	}
	if interval <= 0 {
		interval = readyPollInterval
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	last := "readiness not checked"
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("stage-1 add-ons not ready: %s: %w", last, err)
		}
		pending, err := addonsPending(ctx, kube, dyn)
		if err == nil && pending == "" {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("stage-1 add-ons not ready: %w", err)
			}
			return nil
		}
		last = pending
		if err != nil {
			last = fmt.Sprintf("%s: %v", pending, err)
			if !apierrors.IsNotFound(err) && !apierrors.IsTimeout(err) && !apierrors.IsServerTimeout(err) && !apierrors.IsTooManyRequests(err) && !apierrors.IsServiceUnavailable(err) && ctx.Err() == nil {
				return fmt.Errorf("stage-1 add-ons not ready: %s: %w", pending, err)
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("stage-1 add-ons not ready: %s: %w", last, ctx.Err())
		case <-timer.C:
		}
	}
}

func addonsPending(ctx context.Context, kube kubernetes.Interface, dyn dynamic.Interface) (string, error) {
	crds := dyn.Resource(schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"})
	for _, name := range addonCRDs {
		pending := "CRD " + name + " is not Established"
		crd, err := crds.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return pending, err
		}
		conditions, _, err := unstructured.NestedSlice(crd.Object, "status", "conditions")
		if err != nil {
			return pending, err
		}
		established := false
		for _, condition := range conditions {
			c, ok := condition.(map[string]any)
			if ok && c["type"] == "Established" && c["status"] == "True" {
				established = true
			}
		}
		if !established || crd.GetDeletionTimestamp() != nil {
			return pending, nil
		}
	}
	for _, name := range []string{"cilium-operator", "coredns", "metrics-server"} {
		pending := "Deployment kube-system/" + name + " rollout is not ready"
		dep, err := kube.AppsV1().Deployments("kube-system").Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return pending, err
		}
		desired := int32(1)
		if dep.Spec.Replicas != nil {
			desired = *dep.Spec.Replicas
		}
		s := dep.Status
		if dep.DeletionTimestamp != nil || desired < 1 || s.ObservedGeneration < dep.Generation || s.UpdatedReplicas != desired || s.Replicas != desired || s.ReadyReplicas != desired || s.AvailableReplicas != desired {
			return pending, nil
		}
	}
	for _, name := range []string{"cilium", "cilium-envoy"} {
		pending := "DaemonSet kube-system/" + name + " rollout is not ready"
		ds, err := kube.AppsV1().DaemonSets("kube-system").Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return pending, err
		}
		s := ds.Status
		if ds.DeletionTimestamp != nil || s.ObservedGeneration < ds.Generation || s.DesiredNumberScheduled < 1 || s.UpdatedNumberScheduled != s.DesiredNumberScheduled || s.NumberReady != s.DesiredNumberScheduled || s.NumberAvailable != s.DesiredNumberScheduled || s.NumberMisscheduled != 0 {
			return pending, nil
		}
	}
	nodes, err := kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return "nodes are not ready", err
	}
	ready := 0
	for _, node := range nodes.Items {
		if node.DeletionTimestamp != nil {
			continue
		}
		for _, c := range node.Status.Conditions {
			if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
				ready++
				break
			}
		}
	}
	if ready < minReadyNodes {
		return fmt.Sprintf("%d nodes Ready; need at least %d", ready, minReadyNodes), nil
	}
	return "", nil
}

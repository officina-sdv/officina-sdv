// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

// WorkflowGVR is the Argo Workflows Workflow resource.
var WorkflowGVR = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "workflows"}

// ArgoCDNamespace holds the Applications.
const ArgoCDNamespace = "argocd"

// componentLabel names a hook job's pods.
const componentLabel = "app.kubernetes.io/component"

// wait polls cond until it reports done, fails, or the timeout ends.
func wait(ctx context.Context, what string, timeout, interval time.Duration, cond func(context.Context) (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		done, err := cond(ctx)
		if err != nil || done {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: not done after %s", what, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

// SyncApplication asks Argo CD to sync an Application, as its CLI does,
// through the Application's operation field with the run's cluster
// credential, and waits until the operation ends; its hooks (the handshake
// jobs) run again. Callers check RequireTestLab first.
func SyncApplication(ctx context.Context, k *Kube, name string, timeout, interval time.Duration) error {
	patch, err := json.Marshal(map[string]any{"operation": map[string]any{
		"initiatedBy": map[string]any{"username": ConformanceAccount},
		"sync":        map[string]any{"syncStrategy": map[string]any{"hook": map[string]any{}}},
	}})
	if err != nil {
		return err
	}
	apps := k.Dynamic.Resource(ApplicationGVR).Namespace(ArgoCDNamespace)
	if _, err := apps.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("sync Application %s: %w", name, err)
	}
	return wait(ctx, "sync of Application "+name, timeout, interval, func(ctx context.Context) (bool, error) {
		app, err := apps.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		if _, pending := app.Object["operation"]; pending {
			return false, nil
		}
		phase, _, _ := unstructured.NestedString(app.Object, "status", "operationState", "phase")
		switch phase {
		case "Succeeded":
			return true, nil
		case "Failed", "Error":
			msg, _, _ := unstructured.NestedString(app.Object, "status", "operationState", "message")
			return false, fmt.Errorf("sync of Application %s %s: %s", name, phase, msg)
		}
		return false, nil
	})
}

// NewestPodLogs returns the name and logs of the newest pod of a hook job,
// selected by its component label.
func NewestPodLogs(ctx context.Context, k *Kube, namespace, component string) (string, string, error) {
	list, err := k.Core.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: componentLabel + "=" + component})
	if err != nil {
		return "", "", err
	}
	if len(list.Items) == 0 {
		return "", "", fmt.Errorf("no pod of job %s in %s", component, namespace)
	}
	pods := list.Items
	sort.Slice(pods, func(i, j int) bool { return pods[i].CreationTimestamp.After(pods[j].CreationTimestamp.Time) })
	return PodLogs(ctx, k, namespace, pods[0].Name)
}

// PodLogs returns the name and logs (at most 1 MiB) of a pod.
func PodLogs(ctx context.Context, k *Kube, namespace, pod string) (string, string, error) {
	rc, err := k.Core.CoreV1().Pods(namespace).GetLogs(pod, &corev1.PodLogOptions{}).Stream(ctx)
	if err != nil {
		return pod, "", err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	return pod, string(b), err
}

// SubmitWorkflow runs a WorkflowTemplate as a Workflow with its parameters
// and waits until it ends; it returns the Workflow's name. Callers check
// RequireTestLab first.
func SubmitWorkflow(ctx context.Context, k *Kube, namespace, template string, params map[string]string, timeout, interval time.Duration) (string, error) {
	names := make([]string, 0, len(params))
	for n := range params {
		names = append(names, n)
	}
	sort.Strings(names)
	var ps []any
	for _, n := range names {
		ps = append(ps, map[string]any{"name": n, "value": params[n]})
	}
	wf := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Workflow",
		"metadata": map[string]any{"generateName": template + "-", "namespace": namespace,
			"labels": map[string]any{"officina-sdv.github.io/submitted-by": ConformanceAccount}},
		"spec": map[string]any{"workflowTemplateRef": map[string]any{"name": template}, "arguments": map[string]any{"parameters": ps}},
	}}
	res := k.Dynamic.Resource(WorkflowGVR).Namespace(namespace)
	created, err := res.Create(ctx, wf, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("submit %s: %w", template, err)
	}
	name := created.GetName()
	err = wait(ctx, "Workflow "+name, timeout, interval, func(ctx context.Context) (bool, error) {
		w, err := res.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		phase, _, _ := unstructured.NestedString(w.Object, "status", "phase")
		switch phase {
		case "Succeeded":
			return true, nil
		case "Failed", "Error":
			return false, fmt.Errorf("workflow %s %s", name, phase)
		}
		return false, nil
	})
	return name, err
}

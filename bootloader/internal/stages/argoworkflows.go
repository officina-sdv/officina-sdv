// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

var workflowResource = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "workflows"}

// rotatedParameter is the output parameter in which the rotation workflow
// lists the secrets it rotated, as a JSON array of names.
const rotatedParameter = "rotated"

// ArgoWorkflows is the deployer's Argo Workflows client: it creates a
// Workflow from a WorkflowTemplate through the Kubernetes API with the run's
// credential and waits for it.
type ArgoWorkflows struct {
	Dynamic dynamic.Interface
	// Cluster, when set, is asked for the client on every call instead of
	// Dynamic: a wait may outlast the run's cluster certificate.
	Cluster func(ctx context.Context) (dynamic.Interface, error)
	Poller  Poller
	// Now names the workflow; it defaults to time.Now.
	Now func() time.Time
}

// Submit creates a Workflow that references the template with the
// parameters and returns its name.
func (a ArgoWorkflows) Submit(ctx context.Context, namespace, template string, params map[string]string) (string, error) {
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var ps []any
	for _, k := range keys {
		ps = append(ps, map[string]any{"name": k, "value": params[k]})
	}
	name := fmt.Sprintf("%s-%d", template, now().Unix())
	wf := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Workflow",
		"metadata": map[string]any{"name": name, "namespace": namespace,
			"labels": map[string]any{"officina-sdv.github.io/submitted-by": "officina-bootloader"}},
		"spec": map[string]any{
			"workflowTemplateRef": map[string]any{"name": template},
			"arguments":           map[string]any{"parameters": ps},
		},
	}}
	dyn, err := a.cluster(ctx)
	if err != nil {
		return "", err
	}
	if _, err := dyn.Resource(workflowResource).Namespace(namespace).Create(ctx, wf, metav1.CreateOptions{}); err != nil {
		return "", err
	}
	return name, nil
}

// cluster returns the client of this call.
func (a ArgoWorkflows) cluster(ctx context.Context) (dynamic.Interface, error) {
	if a.Cluster != nil {
		return a.Cluster(ctx)
	}
	return a.Dynamic, nil
}

// Wait waits until the workflow has finished and returns its phase and the
// secrets it reports as rotated.
func (a ArgoWorkflows) Wait(ctx context.Context, namespace, name string) (WorkflowOutcome, error) {
	out := WorkflowOutcome{Name: name}
	p := a.Poller
	if p.Timeout == 0 {
		p.Timeout = time.Hour
	}
	err := p.Wait(ctx, "workflow "+namespace+"/"+name, func(ctx context.Context) (bool, string, error) {
		dyn, err := a.cluster(ctx)
		if err != nil {
			return false, "", err
		}
		wf, err := dyn.Resource(workflowResource).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, "", err
		}
		phase, _, _ := unstructured.NestedString(wf.Object, "status", "phase")
		switch phase {
		case "Succeeded", "Failed", "Error":
		default:
			return false, "phase " + orNone(phase), nil
		}
		out.Phase = phase
		params, _, _ := unstructured.NestedSlice(wf.Object, "status", "outputs", "parameters")
		for _, p := range params {
			m, _ := p.(map[string]any)
			if m["name"] != rotatedParameter {
				continue
			}
			v, _ := m["value"].(string)
			if strings.TrimSpace(v) == "" {
				continue
			}
			if err := json.Unmarshal([]byte(v), &out.Rotated); err != nil {
				return false, "", fmt.Errorf("workflow %s: output %s: %w", name, rotatedParameter, err)
			}
		}
		return true, phase, nil
	})
	return out, err
}

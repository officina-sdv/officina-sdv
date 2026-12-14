// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

func healthyCluster() *dynfake.FakeDynamicClient {
	return gitopsCluster(application("officina-sdv", "Synced", "Healthy", gitRev), cephCluster("rook-ceph", "HEALTH_OK"))
}

// Stage 4 renews the overdue secrets its plan lists after the health wait,
// and reports them as applied changes.
func TestStage4RotatesOverdueSecretsAfterTheHealthWait(t *testing.T) {
	wf := &fakeWorkflows{phase: "Succeeded", rotated: []string{"sso-harbor"}}
	s4 := newStage4(healthyCluster())
	s4.Rotation = &stages.SecretRotation{Workflows: wf, MaxAgeDays: 30}
	rec := &recorder{}
	p := planWithSecrets("sso-harbor")
	res, err := registry(t, rec.stage(1), rec.stage(2), rec.stage(3), s4, rec.stage(5)).Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(wf.submitted) != 1 || wf.submitted[0]["scope"] != "overdue" {
		t.Fatalf("submissions %v", wf.submitted)
	}
	if !slices.ContainsFunc(res.Applied.Infrastructure, func(c planner.InfraChange) bool { return c.Resource == "secret/sso-harbor" }) {
		t.Errorf("applied %v lacks the rotated secret", res.Applied.Infrastructure)
	}
}

func TestStage4WithoutOverdueSecretsSubmitsNothing(t *testing.T) {
	wf := &fakeWorkflows{phase: "Succeeded"}
	s4 := newStage4(healthyCluster())
	s4.Rotation = &stages.SecretRotation{Workflows: wf, MaxAgeDays: 30}
	if err := s4.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatal(err)
	}
	if len(wf.submitted) != 0 {
		t.Errorf("submissions %v", wf.submitted)
	}
}

var workflowGVR = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "workflows"}

// The deployer's Argo Workflows client submits a Workflow from the
// template with the parameters and reads its phase and the rotated
// secrets from its output parameter.
func TestArgoWorkflowsClient(t *testing.T) {
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{workflowGVR: "WorkflowList"})
	c := stages.ArgoWorkflows{Dynamic: dyn, Poller: stages.Poller{Timeout: time.Second, Interval: 5 * time.Millisecond}}
	ctx := context.Background()
	name, err := c.Submit(ctx, "officina-handshake", "officina-secret-rotation", map[string]string{"scope": "overdue", "max-age-days": "30"})
	if err != nil {
		t.Fatal(err)
	}
	wf, err := dyn.Resource(workflowGVR).Namespace("officina-handshake").Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ref, _, _ := unstructured.NestedString(wf.Object, "spec", "workflowTemplateRef", "name")
	params, _, _ := unstructured.NestedSlice(wf.Object, "spec", "arguments", "parameters")
	if ref != "officina-secret-rotation" || len(params) != 2 {
		t.Fatalf("workflow %v", wf.Object["spec"])
	}
	_ = unstructured.SetNestedField(wf.Object, "Succeeded", "status", "phase")
	_ = unstructured.SetNestedSlice(wf.Object, []any{map[string]any{"name": "rotated", "value": `["rgw-admin","sso-harbor"]`}}, "status", "outputs", "parameters")
	if _, err := dyn.Resource(workflowGVR).Namespace("officina-handshake").Update(ctx, wf, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	out, err := c.Wait(ctx, "officina-handshake", name)
	if err != nil {
		t.Fatal(err)
	}
	if out.Name != name || out.Phase != "Succeeded" || !slices.Equal(out.Rotated, []string{"rgw-admin", "sso-harbor"}) {
		t.Errorf("outcome %+v", out)
	}
}

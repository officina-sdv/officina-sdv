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

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const oldRev = "fedcba9876543210fedcba9876543210fedcba98"

// withOperation gives an Application a sync operation in a phase at a
// revision, as Argo CD records it.
func withOperation(u *unstructured.Unstructured, phase, rev string) *unstructured.Unstructured {
	_ = unstructured.SetNestedField(u.Object, phase, "status", "operationState", "phase")
	_ = unstructured.SetNestedField(u.Object, rev, "status", "operationState", "operation", "sync", "revision")
	return u
}

// A sync operation that Argo CD still runs at another revision (from an
// earlier run, retrying without end) keeps an Application from the target
// revision. Stage 4 ends each such operation before it waits, the way the
// Argo CD command terminate-op does, and reports each one; operations at
// the target revision and finished operations stay as they are.
func TestStage4EndsSyncOperationsAtAnotherRevision(t *testing.T) {
	dyn := gitopsCluster(
		withOperation(application("officina-sdv", "Synced", "Healthy", gitRev), "Running", oldRev),
		withOperation(application("admission", "Synced", "Healthy", gitRev), "Running", oldRev),
		withOperation(application("namespaces", "Synced", "Healthy", gitRev), "Running", gitRev),
		withOperation(application("databases", "Synced", "Healthy", gitRev), "Failed", oldRev),
		application("object-store", "Synced", "Healthy", gitRev),
		cephCluster("rook-ceph", "HEALTH_OK"),
	)
	var out bytes.Buffer
	s4 := newStage4(dyn)
	s4.Log = slog.New(slog.NewTextHandler(&out, nil))
	// The operation at the target revision is left running, and stage 4
	// waits for it: in this lab it never ends, so the wait times out on it
	// alone.
	if err := s4.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err == nil ||
		!strings.Contains(err.Error(), "not reconciled: namespaces (operation Running") {
		t.Fatalf("%v, want the wait to end on the running operation of namespaces only", err)
	}
	phase := func(name string) string {
		u, err := dyn.Resource(appGVR).Namespace("argocd").Get(context.Background(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		p, _, _ := unstructured.NestedString(u.Object, "status", "operationState", "phase")
		return p
	}
	for name, want := range map[string]string{
		"officina-sdv": "Terminating", "admission": "Terminating",
		"namespaces": "Running", "databases": "Failed", "object-store": "",
	} {
		if got := phase(name); got != want {
			t.Errorf("%s: operation phase %q, want %q", name, got, want)
		}
	}
	log := out.String()
	for _, name := range []string{"officina-sdv", "admission"} {
		if !strings.Contains(log, "application="+name) || !strings.Contains(log, oldRev[:12]) {
			t.Errorf("the output does not report the ended operation of %s:\n%s", name, log)
		}
	}
	for _, name := range []string{"namespaces", "databases", "object-store"} {
		if strings.Contains(log, "application="+name) {
			t.Errorf("the output reports %s, whose operation was not ended:\n%s", name, log)
		}
	}
	patches := 0
	for _, a := range dyn.Actions() {
		switch a.GetVerb() {
		case "patch":
			patches++
		case "list", "get":
		default:
			t.Errorf("stage 4 made a %s call", a.GetVerb())
		}
	}
	if patches != 2 {
		t.Errorf("%d patches, want 2", patches)
	}
}

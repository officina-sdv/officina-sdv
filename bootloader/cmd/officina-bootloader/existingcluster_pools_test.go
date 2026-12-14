// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// An existing cluster has no servers in the lab configuration: its nodes
// and their pools come with the cluster, and the pool changes of stage 1
// (joins, moves, removals over SSH) do not apply. plan on an installed
// existing cluster therefore adds no pool change and no blocker, instead
// of failing for "too few servers".
func TestPlanAddsNoPoolChangesOnAnExistingCluster(t *testing.T) {
	cfg, _ := existingLab(t)
	var nodes []runtime.Object
	for _, n := range []string{"officina-lab0-control-plane", "officina-lab0-worker", "officina-lab0-worker2"} {
		nodes = append(nodes, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: n,
			Labels: map[string]string{"officina-sdv.github.io/pool": "platform"}}})
	}
	s := &session{cfg: cfg, runID: s3RunID, kube: fake.NewClientset(nodes...)}
	p := &planner.Plan{}
	if err := s.addPools(context.Background(), p); err != nil {
		t.Fatalf("addPools: %v, want no pool check on an existing cluster", err)
	}
	if len(p.Infrastructure.Changes) != 0 || len(p.ApplyBlockers) != 0 {
		t.Errorf("changes %+v, blockers %+v, want none", p.Infrastructure.Changes, p.ApplyBlockers)
	}
}

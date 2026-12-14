// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

type stage1Fake struct {
	f       *collectFakes
	changes []planner.InfraChange
	err     error
}

func (s stage1Fake) Changes(context.Context) ([]planner.InfraChange, error) {
	s.f.calls = append(s.f.calls, "stage1")
	return s.changes, s.err
}

// On an existing cluster, stage 1 lists its own changes (the add-ons and the
// unseal key): no Ansible check mode and no add-on diff run, and the plan
// carries the stage's changes before the OpenTofu stages.
func TestCollectExistingClusterStage1(t *testing.T) {
	f := &collectFakes{}
	want := []planner.InfraChange{
		{Stage: "stage1", Resource: "addon/cilium", Action: planner.ActionCreate},
		{Stage: "stage1", Resource: "file/existing-cluster/openbao-unseal/unseal.key", Action: planner.ActionCreate},
	}
	r := planner.Runners{Stage1: stage1Fake{f: f, changes: want}, Tofu: f, GitOps: gitopsFake{f},
		PlanDir: "/var/lib/officina-bootloader/run", ClusterExists: true, Revision: revision}
	src, err := planner.Collect(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	calls := []string{"stage1", "tofu:stage2:tofu-stage2.plan", "tofu:stage3:tofu-stage3.plan", "gitops:" + revision}
	if !slices.Equal(f.calls, calls) {
		t.Errorf("calls %v, want %v", f.calls, calls)
	}
	if len(src.Ansible) != 0 || src.Addons != nil {
		t.Errorf("sources %+v: want no Ansible output and no add-on diff", src)
	}
	p, err := planner.Build(planner.Header{RunID: "r", LabName: "lab0", GitRevision: revision}, planner.Environment{}, src)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Infrastructure.Changes) < 2 || !slices.Equal(p.Infrastructure.Changes[:2], want) {
		t.Errorf("changes %+v, want the stage-1 changes first", p.Infrastructure.Changes)
	}

	f = &collectFakes{}
	r.Stage1 = stage1Fake{f: f, err: errors.New("no cluster")}
	if _, err := planner.Collect(context.Background(), r); err == nil {
		t.Error("a failed stage-1 diff was ignored")
	}
}

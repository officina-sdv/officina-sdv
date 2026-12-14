// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// exitErr is a stage failure with an exit status.
type exitErr struct{ code int }

func (e exitErr) Error() string { return fmt.Sprintf("stage failed with exit %d", e.code) }
func (e exitErr) ExitCode() int { return e.code }

// fakeStage records that it ran and asks for each of its changes before it
// makes it.
type fakeStage struct {
	n       int
	err     error
	changes []stages.Change
	ran     *[]int
	made    *[]string
}

func (f fakeStage) Number() int  { return f.n }
func (f fakeStage) Name() string { return fmt.Sprintf("stage%d", f.n) }

func (f fakeStage) Run(_ context.Context, rc *stages.RunContext) error {
	*f.ran = append(*f.ran, f.n)
	for _, c := range f.changes {
		if err := rc.Change(c); err != nil {
			return err
		}
		*f.made = append(*f.made, c.Resource)
	}
	return f.err
}

type recorder struct {
	ran  []int
	made []string
}

func (r *recorder) stage(n int) fakeStage { return fakeStage{n: n, ran: &r.ran, made: &r.made} }

func registry(t *testing.T, ss ...stages.Stage) *stages.Registry {
	t.Helper()
	r, err := stages.NewRegistry(ss...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func emptyPlan() *planner.Plan {
	return &planner.Plan{Infrastructure: planner.Infrastructure{Changes: []planner.InfraChange{}}, GitOps: planner.GitOps{Changes: []planner.GitOpsChange{}}}
}

func exitOf(t *testing.T, err error) int {
	t.Helper()
	var c interface{ ExitCode() int }
	if !errors.As(err, &c) {
		t.Fatalf("error %v carries no exit status", err)
	}
	return c.ExitCode()
}

func TestRegistryRunsAllStagesInOrder(t *testing.T) {
	rec := &recorder{}
	// Registered out of order; they run by number.
	r := registry(t, rec.stage(3), rec.stage(1), rec.stage(5), rec.stage(2), rec.stage(4))
	res, err := r.Run(context.Background(), emptyPlan())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !slices.Equal(rec.ran, []int{1, 2, 3, 4, 5}) {
		t.Errorf("stages ran %v", rec.ran)
	}
	if res.StageReached != 5 {
		t.Errorf("stage reached %d, want 5", res.StageReached)
	}
	if len(res.Timings) != 5 || res.Timings[0].Name != "stage1" {
		t.Errorf("timings %+v", res.Timings)
	}
}

func TestRegistryStopsAtTheFirstStageNotRegistered(t *testing.T) {
	for _, c := range []struct {
		registered []int
		ran        []int
		after      int
	}{
		{[]int{1}, []int{1}, 1},
		{[]int{1, 2}, []int{1, 2}, 2},
		{[]int{1, 3}, []int{1}, 1},
		{[]int{1, 2, 3, 4}, []int{1, 2, 3, 4}, 4},
	} {
		t.Run(fmt.Sprint(c.registered), func(t *testing.T) {
			rec := &recorder{}
			var ss []stages.Stage
			for _, n := range c.registered {
				ss = append(ss, rec.stage(n))
			}
			res, err := registry(t, ss...).Run(context.Background(), emptyPlan())
			if err == nil {
				t.Fatal("a run with a missing stage succeeded")
			}
			want := fmt.Sprintf("stopped after stage %d: stage %d is not part of this release", c.after, c.after+1)
			if err.Error() != want {
				t.Errorf("message %q, want %q", err.Error(), want)
			}
			if !errors.Is(err, stages.ErrStageNotInRelease) {
				t.Errorf("error %v is not ErrStageNotInRelease", err)
			}
			if exitOf(t, err) != 1 {
				t.Errorf("exit %d, want 1", exitOf(t, err))
			}
			if !slices.Equal(rec.ran, c.ran) {
				t.Errorf("stages ran %v, want %v", rec.ran, c.ran)
			}
			if res.StageReached != c.after {
				t.Errorf("stage reached %d, want %d", res.StageReached, c.after)
			}
		})
	}
}

func TestRegistryWithoutStagesStopsBeforeStageOne(t *testing.T) {
	res, err := registry(t).Run(context.Background(), emptyPlan())
	if err == nil || err.Error() != "stopped after stage 0: stage 1 is not part of this release" {
		t.Fatalf("empty registry: %v", err)
	}
	if res.StageReached != 0 {
		t.Errorf("stage reached %d", res.StageReached)
	}
}

func TestRegistryKeepsTheExitStatusOfAFailingStage(t *testing.T) {
	rec := &recorder{}
	failing := rec.stage(2)
	failing.err = exitErr{8}
	res, err := registry(t, rec.stage(1), failing, rec.stage(3)).Run(context.Background(), emptyPlan())
	if err == nil || exitOf(t, err) != 8 {
		t.Fatalf("failing stage: %v, want exit 8", err)
	}
	if strings.Contains(err.Error(), "not part of this release") {
		t.Errorf("a failing stage reported as missing: %v", err)
	}
	if !slices.Equal(rec.ran, []int{1, 2}) || res.StageReached != 2 {
		t.Errorf("ran %v, reached %d", rec.ran, res.StageReached)
	}
}

func TestOnlyPlannedChangesAreMade(t *testing.T) {
	p := emptyPlan()
	p.Infrastructure.Changes = []planner.InfraChange{
		{Stage: "stage1", Resource: "node1/os_baseline : Create the data mount point", Action: "create", Reason: "new"},
	}
	p.GitOps.Changes = []planner.GitOpsChange{
		{Application: "officina-sdv", Resource: "Application/namespaces", Action: "create", Reason: "to be created"},
	}
	rec := &recorder{}
	s1 := rec.stage(1)
	s1.changes = []stages.Change{{Layer: stages.LayerInfrastructure, Stage: "stage1", Resource: "node1/os_baseline : Create the data mount point", Action: "create"}}
	s2 := rec.stage(2)
	s2.changes = []stages.Change{{Layer: stages.LayerGitOps, Application: "officina-sdv", Resource: "Application/namespaces", Action: "create"}}
	s3 := rec.stage(3)
	s3.changes = []stages.Change{
		{Layer: stages.LayerInfrastructure, Stage: "stage3", Resource: "helm_release.unplanned", Action: "create"},
		{Layer: stages.LayerInfrastructure, Stage: "stage3", Resource: "helm_release.never-reached", Action: "create"},
	}

	res, err := registry(t, s1, s2, s3, rec.stage(4), rec.stage(5)).Run(context.Background(), p)
	if err == nil {
		t.Fatal("an unplanned change was accepted")
	}
	if exitOf(t, err) != 1 || !strings.Contains(err.Error(), "helm_release.unplanned") {
		t.Errorf("unplanned change: %v, want exit 1 naming the resource", err)
	}
	var unplanned *stages.UnplannedChangeError
	if !errors.As(err, &unplanned) || unplanned.Resource != "helm_release.unplanned" {
		t.Errorf("error %v is not an UnplannedChangeError for the resource", err)
	}
	if want := []string{"node1/os_baseline : Create the data mount point", "Application/namespaces"}; !slices.Equal(rec.made, want) {
		t.Errorf("changes made %v, want only the planned %v", rec.made, want)
	}
	if !slices.Equal(rec.ran, []int{1, 2, 3}) || res.StageReached != 3 {
		t.Errorf("ran %v, reached %d", rec.ran, res.StageReached)
	}
	if len(res.Applied.Infrastructure) != 1 || res.Applied.Infrastructure[0].Resource != "node1/os_baseline : Create the data mount point" {
		t.Errorf("applied infrastructure %+v", res.Applied.Infrastructure)
	}
	if len(res.Applied.GitOps) != 1 || res.Applied.GitOps[0].Resource != "Application/namespaces" {
		t.Errorf("applied gitops %+v", res.Applied.GitOps)
	}
}

func TestPlannedChangeWithAnotherActionIsRefused(t *testing.T) {
	p := emptyPlan()
	p.Infrastructure.Changes = []planner.InfraChange{{Stage: "stage1", Resource: "node1/x", Action: "update", Reason: "changed"}}
	rec := &recorder{}
	s1 := rec.stage(1)
	s1.changes = []stages.Change{{Layer: stages.LayerInfrastructure, Stage: "stage1", Resource: "node1/x", Action: "delete"}}
	_, err := registry(t, s1).Run(context.Background(), p)
	var unplanned *stages.UnplannedChangeError
	if !errors.As(err, &unplanned) {
		t.Fatalf("a change with an unplanned action: %v", err)
	}
	if len(rec.made) != 0 {
		t.Errorf("made %v", rec.made)
	}
}

func TestRegistryRefusesBadRegistrations(t *testing.T) {
	rec := &recorder{}
	if _, err := stages.NewRegistry(rec.stage(1), rec.stage(1)); err == nil {
		t.Error("two stages with one number accepted")
	}
	for _, n := range []int{0, 6} {
		if _, err := stages.NewRegistry(rec.stage(n)); err == nil {
			t.Errorf("stage number %d accepted", n)
		}
	}
}

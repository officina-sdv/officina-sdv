// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// Stages are numbered 1 to LastStage and run in that order.
const LastStage = 5

// Change layers.
const (
	LayerInfrastructure = planner.LayerInfrastructure
	LayerGitOps         = planner.LayerGitOps
)

// exitInternal is the exit status of a run stopped by the deployer itself.
const exitInternal = 1

// ErrStageNotInRelease means that apply reached a stage this build does not
// register.
var ErrStageNotInRelease = errors.New("stage is not part of this release")

// Stage is one deployer stage.
type Stage interface {
	Number() int
	Name() string
	// Run makes the stage's changes. Before every change it calls
	// RunContext.Change, and stops when that refuses.
	Run(ctx context.Context, rc *RunContext) error
}

// Change is one change a stage is about to make.
type Change struct {
	Layer       string
	Stage       string
	Application string
	Resource    string
	Action      string
}

// Applied lists the changes a run made, in the shape of the plan's changes.
type Applied struct {
	Infrastructure []planner.InfraChange  `json:"infrastructure"`
	GitOps         []planner.GitOpsChange `json:"gitops"`
}

// StageTiming is when a stage ran.
type StageTiming struct {
	Name      string
	StartedAt time.Time
	EndedAt   time.Time
}

// Result is the outcome of a registry run.
type Result struct {
	// StageReached is the last stage that started (0 if none).
	StageReached int
	Applied      Applied
	Timings      []StageTiming
}

// RunContext is what a stage sees of its run.
type RunContext struct {
	Plan    *planner.Plan
	applied *Applied
	timings *[]StageTiming
	current StageTiming
	now     func() time.Time
}

// Timings returns the timings of the stages that ended and of the running
// stage, which ends now. Stage 5 puts them in the run's evidence record.
func (rc *RunContext) Timings() []StageTiming {
	var out []StageTiming
	if rc.timings != nil {
		out = append(out, *rc.timings...)
	}
	if rc.current.Name != "" && rc.now != nil {
		c := rc.current
		c.EndedAt = rc.now()
		out = append(out, c)
	}
	return out
}

// Admit admits a change only if the run's plan lists it with the same
// action. A refused change must not be made. An admitted change is
// reported as applied only once it is made (Record).
func (rc *RunContext) Admit(c Change) error {
	if _, _, ok := rc.planned(c); ok {
		return nil
	}
	return &UnplannedChangeError{Change: c}
}

// Record reports an admitted change as applied; a change the plan does not
// list is not recorded.
func (rc *RunContext) Record(c Change) {
	infra, gitops, ok := rc.planned(c)
	switch {
	case !ok || rc.applied == nil:
	case c.Layer == LayerInfrastructure:
		rc.applied.Infrastructure = append(rc.applied.Infrastructure, infra)
	default:
		rc.applied.GitOps = append(rc.applied.GitOps, gitops)
	}
}

// Change admits a change that is already made and records it as applied.
func (rc *RunContext) Change(c Change) error {
	if err := rc.Admit(c); err != nil {
		return err
	}
	rc.Record(c)
	return nil
}

// planned returns the plan's entry of a change.
func (rc *RunContext) planned(c Change) (planner.InfraChange, planner.GitOpsChange, bool) {
	if rc.Plan == nil {
		return planner.InfraChange{}, planner.GitOpsChange{}, false
	}
	switch c.Layer {
	case LayerInfrastructure:
		for _, p := range rc.Plan.Infrastructure.Changes {
			if p.Stage == c.Stage && p.Resource == c.Resource && p.Action == c.Action {
				return p, planner.GitOpsChange{}, true
			}
		}
	case LayerGitOps:
		for _, p := range rc.Plan.GitOps.Changes {
			if p.Application == c.Application && p.Resource == c.Resource && p.Action == c.Action {
				return planner.InfraChange{}, p, true
			}
		}
	}
	return planner.InfraChange{}, planner.GitOpsChange{}, false
}

// admitInfra admits every infrastructure change through the run's plan.
func admitInfra(rc *RunContext, changes []planner.InfraChange) error {
	for _, c := range changes {
		if err := rc.Admit(Change{Layer: LayerInfrastructure, Stage: c.Stage, Resource: c.Resource, Action: c.Action}); err != nil {
			return err
		}
	}
	return nil
}

// recordInfra records infrastructure changes as applied: all of them when
// err is nil; after a failed OpenTofu apply only the resources it
// completed; after any other failure none.
func recordInfra(rc *RunContext, changes []planner.InfraChange, err error) {
	done := func(planner.InfraChange) bool { return err == nil }
	var ae *TofuApplyError
	if err != nil && errors.As(err, &ae) {
		done = func(c planner.InfraChange) bool { return slices.Contains(ae.Completed, c.Resource) }
	}
	for _, c := range changes {
		if done(c) {
			rc.Record(Change{Layer: LayerInfrastructure, Stage: c.Stage, Resource: c.Resource, Action: c.Action})
		}
	}
}

// NotInReleaseError stops apply after the last registered stage (exit 1).
type NotInReleaseError struct{ After int }

func (e *NotInReleaseError) Error() string {
	return fmt.Sprintf("stopped after stage %d: stage %d is not part of this release", e.After, e.After+1)
}

// Unwrap lets errors.Is match ErrStageNotInRelease.
func (e *NotInReleaseError) Unwrap() error { return ErrStageNotInRelease }

// ExitCode implements the exit status.
func (e *NotInReleaseError) ExitCode() int { return exitInternal }

// UnplannedChangeError stops a stage before a change its plan did not list
// (exit 1).
type UnplannedChangeError struct {
	Change
}

func (e *UnplannedChangeError) Error() string {
	where := e.Stage
	if e.Layer == LayerGitOps {
		where = e.Application
	}
	return fmt.Sprintf("change not in the plan, stopped before it: %s %s %s (%s)", e.Layer, where, e.Resource, e.Action)
}

// ExitCode implements the exit status.
func (e *UnplannedChangeError) ExitCode() int { return exitInternal }

// Registry holds the stages of this build.
type Registry struct {
	stages map[int]Stage
	// Now is the clock of the stage timings.
	Now func() time.Time
	// OnStage, when set, is called with each stage's number before the
	// stage runs (the fault points of a test lab).
	OnStage func(n int)
}

// NewRegistry registers stages; each number from 1 to 5 at most once.
func NewRegistry(ss ...Stage) (*Registry, error) {
	r := &Registry{stages: map[int]Stage{}, Now: time.Now}
	for _, s := range ss {
		n := s.Number()
		if n < 1 || n > LastStage {
			return nil, fmt.Errorf("stage %s has number %d, outside 1-%d", s.Name(), n, LastStage)
		}
		if _, dup := r.stages[n]; dup {
			return nil, fmt.Errorf("stage %d registered twice", n)
		}
		r.stages[n] = s
	}
	return r, nil
}

// Numbers returns the registered stage numbers in order.
func (r *Registry) Numbers() []int {
	out := make([]int, 0, len(r.stages))
	for n := range r.stages {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

// Run runs the stages 1 to 5 in order. It stops at the first stage this build
// does not register, with a NotInReleaseError, and at the first stage that
// fails, with that stage's error unchanged.
func (r *Registry) Run(ctx context.Context, p *planner.Plan) (Result, error) {
	res := Result{Applied: Applied{Infrastructure: []planner.InfraChange{}, GitOps: []planner.GitOpsChange{}}}
	rc := &RunContext{Plan: p, applied: &res.Applied, timings: &res.Timings, now: r.Now}
	for n := 1; n <= LastStage; n++ {
		s, ok := r.stages[n]
		if !ok {
			return res, &NotInReleaseError{After: n - 1}
		}
		res.StageReached = n
		if r.OnStage != nil {
			r.OnStage(n)
		}
		t := StageTiming{Name: s.Name(), StartedAt: r.Now()}
		rc.current = t
		err := s.Run(ctx, rc)
		rc.current = StageTiming{}
		t.EndedAt = r.Now()
		res.Timings = append(res.Timings, t)
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

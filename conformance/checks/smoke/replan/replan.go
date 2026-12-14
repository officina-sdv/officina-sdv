// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package replan is the smoke check smoke.replan: a plan right after apply
// has no change at either layer.
package replan

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.replan"

// Check is the registration of smoke.replan.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// Summary counts the changes of a plan at each layer.
type Summary struct {
	InfrastructureChanges int
	GitOpsChanges         int
}

// Planner produces the plan of the lab.
type Planner interface {
	Plan(ctx context.Context) (Summary, error)
}

// PlannerFunc adapts a function to a Planner.
type PlannerFunc func(ctx context.Context) (Summary, error)

// Plan calls f.
func (f PlannerFunc) Plan(ctx context.Context) (Summary, error) { return f(ctx) }

// NewPlanner returns the planner of a run. The deployer replaces it with its
// planner, run in-process; the conformance runner runs the deployer's plan
// command.
var NewPlanner = func(env *checks.Env) (Planner, error) {
	d, err := labkit.NewDeployer(env)
	if err != nil {
		return nil, err
	}
	return DeployerPlanner{Deployer: d, Args: labkit.OperatorArgs(env)}, nil
}

// DeployerPlanner runs "plan --output json" through the deployer.
type DeployerPlanner struct {
	Deployer labkit.Deployer
	Args     []string
}

// Plan runs the plan command and counts its changes.
func (p DeployerPlanner) Plan(ctx context.Context) (Summary, error) {
	args := append([]string{"plan"}, p.Args...)
	res, err := p.Deployer.Run(ctx, append(args, "--output", "json"), nil)
	if err != nil {
		return Summary{}, err
	}
	if res.ExitCode != 0 {
		return Summary{}, fmt.Errorf("plan exited %d", res.ExitCode)
	}
	return ParsePlan(res.Stdout)
}

// ParsePlan counts the changes of a plan document.
func ParsePlan(data []byte) (Summary, error) {
	var doc struct {
		Infrastructure struct {
			Changes []json.RawMessage `json:"changes"`
		} `json:"infrastructure"`
		GitOps struct {
			Changes []json.RawMessage `json:"changes"`
		} `json:"gitops"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Summary{}, fmt.Errorf("plan output: %w", err)
	}
	return Summary{InfrastructureChanges: len(doc.Infrastructure.Changes), GitOpsChanges: len(doc.GitOps.Changes)}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	pl, err := NewPlanner(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, pl)
}

// Evaluate passes when the plan has no change at either layer.
func Evaluate(ctx context.Context, pl Planner) (checks.Report, error) {
	s, err := pl.Plan(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	var p labkit.Problems
	if s.InfrastructureChanges != 0 {
		p.Addf("the plan lists %d infrastructure changes, want 0", s.InfrastructureChanges)
	}
	if s.GitOpsChanges != 0 {
		p.Addf("the plan lists %d GitOps changes, want 0", s.GitOpsChanges)
	}
	return p.Report(map[string]any{"infrastructureChanges": s.InfrastructureChanges, "gitopsChanges": s.GitOpsChanges}), nil
}

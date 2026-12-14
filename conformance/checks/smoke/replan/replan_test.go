// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package replan

import (
	"context"
	"errors"
	"io"
	"reflect"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

type fakeDeployer struct {
	res  labkit.DeployerResult
	args []string
}

func (f *fakeDeployer) Run(_ context.Context, args []string, _ io.Reader) (labkit.DeployerResult, error) {
	f.args = args
	return f.res, nil
}

func TestZeroChangesPass(t *testing.T) {
	rep, err := Evaluate(context.Background(), PlannerFunc(func(context.Context) (Summary, error) { return Summary{}, nil }))
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v", rep.Verdict, err)
	}
}

func TestChangesFail(t *testing.T) {
	for _, s := range []Summary{{InfrastructureChanges: 1}, {GitOpsChanges: 2}} {
		rep, err := Evaluate(context.Background(), PlannerFunc(func(context.Context) (Summary, error) { return s, nil }))
		if err != nil || rep.Verdict != checks.Fail {
			t.Errorf("%+v: verdict %s, err %v", s, rep.Verdict, err)
		}
	}
}

func TestDeployerPlanner(t *testing.T) {
	d := &fakeDeployer{res: labkit.DeployerResult{Stdout: []byte(`{"infrastructure":{"changes":[{"stage":"stage2"}]},"gitops":{"changes":[]},"changeCount":1}`)}}
	s, err := DeployerPlanner{Deployer: d, Args: []string{"--operator", "smoke"}}.Plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s != (Summary{InfrastructureChanges: 1}) {
		t.Errorf("summary = %+v", s)
	}
	if want := []string{"plan", "--operator", "smoke", "--output", "json"}; !reflect.DeepEqual(d.args, want) {
		t.Errorf("args = %v, want %v", d.args, want)
	}
	d.res = labkit.DeployerResult{ExitCode: 3}
	if _, err := (DeployerPlanner{Deployer: d}).Plan(context.Background()); err == nil {
		t.Error("a failed plan was accepted")
	}
	if _, err := ParsePlan([]byte("{")); err == nil {
		t.Error("invalid plan output was accepted")
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	res := checks.Execute(context.Background(), Check, &checks.Env{})
	if res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
	var ue *checks.UnreachableError
	if _, err := NewPlanner(&checks.Env{}); !errors.As(err, &ue) {
		t.Errorf("NewPlanner without a deployer: %v", err)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// clock advances by step on every call.
func clock(step time.Duration) func() time.Time {
	t := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	return func() time.Time { t = t.Add(step); return t }
}

func manifest(devs ...Deviation) Manifest {
	return Manifest{Components: []json.RawMessage{[]byte(`{"name":"harbor-core"}`)}, Running: []json.RawMessage{[]byte(`{}`)}, Deviations: devs}
}

func fixed(m Manifest) Builder {
	return BuilderFunc(func(context.Context) (Manifest, error) { return m, nil })
}

func TestNoDeviationPasses(t *testing.T) {
	rep, err := Evaluate(context.Background(), fixed(manifest()), clock(10*time.Second))
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v, %v", rep.Verdict, err, rep.Observations)
	}
	if rep.Details["durationSeconds"] != 10 {
		t.Errorf("durationSeconds = %v", rep.Details["durationSeconds"])
	}
}

func TestDeviationFails(t *testing.T) {
	rep, _ := Evaluate(context.Background(), fixed(manifest(Deviation{Reason: "not-by-digest", Image: "x:latest"})), clock(time.Second))
	if rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, want fail", rep.Verdict)
	}
}

func TestSlowManifestFails(t *testing.T) {
	rep, _ := Evaluate(context.Background(), fixed(manifest()), clock(MaxDuration))
	if rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, want fail", rep.Verdict)
	}
}

func TestEmptyManifestFails(t *testing.T) {
	rep, _ := Evaluate(context.Background(), fixed(Manifest{}), clock(time.Second))
	if rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, want fail", rep.Verdict)
	}
}

type fakeDeployer struct{ res labkit.DeployerResult }

func (f fakeDeployer) Run(context.Context, []string, io.Reader) (labkit.DeployerResult, error) {
	return f.res, nil
}

func TestDeployerBuilder(t *testing.T) {
	out := `{"components":[{"name":"a"}],"running":[],"deviations":[{"reason":"unsigned","image":"x@sha256:1"}]}`
	m, err := DeployerBuilder{Deployer: fakeDeployer{labkit.DeployerResult{Stdout: []byte(out)}}}.Build(context.Background())
	if err != nil || len(m.Deviations) != 1 || m.Deviations[0].Reason != "unsigned" {
		t.Errorf("manifest %+v, err %v", m, err)
	}
	if _, err := (DeployerBuilder{Deployer: fakeDeployer{labkit.DeployerResult{ExitCode: 1}}}).Build(context.Background()); err == nil {
		t.Error("a failed versions command was accepted")
	}
	if _, err := (DeployerBuilder{Deployer: fakeDeployer{labkit.DeployerResult{Stdout: []byte("x")}}}).Build(context.Background()); err == nil {
		t.Error("invalid output was accepted")
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

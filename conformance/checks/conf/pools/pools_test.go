// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package pools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeLab adds and moves the spare like a lab whose pools work, unless a
// field breaks it.
type fakeLab struct {
	pool        string
	now         time.Time
	slowAdd     bool
	noTaint     bool
	podRuns     bool // the untolerating pod runs
	oneChange   bool // the move plans only the label
	unknownOK   bool // the unknown pool is accepted
	unavailable bool
}

func (f *fakeLab) Spare() (string, error) { return "node4", nil }

func (f *fakeLab) Plan(_ context.Context, pool string) (labkit.DeployerResult, error) {
	if pool == "gpu" {
		if f.unknownOK {
			return labkit.DeployerResult{}, nil
		}
		return labkit.DeployerResult{ExitCode: 2, Stderr: []byte("servers[3].pool: unknown node pool; must be one of " + strings.Join(ValidPools, ", "))}, nil
	}
	changes := []map[string]string{{"resource": "node/node4/label/" + PoolLabel}}
	if !f.oneChange {
		changes = append(changes, map[string]string{"resource": "node/node4/taint/" + PoolLabel})
	}
	b, _ := json.Marshal(map[string]any{"infrastructure": map[string]any{"changes": changes}})
	return labkit.DeployerResult{Stdout: b}, nil
}

func (f *fakeLab) Apply(_ context.Context, pool string) (labkit.DeployerResult, error) {
	f.now = f.now.Add(20 * time.Minute)
	if f.slowAdd && f.pool == "" {
		f.now = f.now.Add(2 * time.Hour)
	}
	f.pool = pool
	return labkit.DeployerResult{}, nil
}

func (f *fakeLab) Node(context.Context, string) (Node, error) {
	n := Node{Exists: f.pool != "", Label: f.pool}
	if !f.noTaint {
		n.Taints = []string{taint(f.pool)}
	}
	return n, nil
}

func (f *fakeLab) RunPod(_ context.Context, _ string, tolerate bool) (Pod, error) {
	if f.unavailable {
		return Pod{}, needs("a signed test image")
	}
	if tolerate || f.podRuns {
		return Pod{Phase: "Running", Node: "node4"}, nil
	}
	return Pod{Phase: "Pending", UntoleratedTaint: true}, nil
}

func (f *fakeLab) Now() time.Time { return f.now }

func evalFake(t *testing.T, f *fakeLab) checks.Report {
	t.Helper()
	r, err := Evaluate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPoolsPass(t *testing.T) {
	r := evalFake(t, &fakeLab{})
	if r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
	if r.Details["addNodeSeconds"] != 1200 {
		t.Errorf("add duration %v", r.Details["addNodeSeconds"])
	}
}

func TestPoolsFailures(t *testing.T) {
	cases := map[string]struct {
		breakIt func(f *fakeLab)
		want    string
	}{
		"slow join":                 {func(f *fakeLab) { f.slowAdd = true }, "more than 1h0m0s"},
		"joined without its taint":  {func(f *fakeLab) { f.noTaint = true }, "joined with label"},
		"untolerating pod runs":     {func(f *fakeLab) { f.podRuns = true }, "without the toleration"},
		"move plans only the label": {func(f *fakeLab) { f.oneChange = true }, "its label and its taint"},
		"unknown pool accepted":     {func(f *fakeLab) { f.unknownOK = true }, "unknown pool gpu"},
		"no test pods on this lab":  {func(f *fakeLab) { f.unavailable = true }, "needs a signed test image"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeLab{}
			tc.breakIt(f)
			r := evalFake(t, f)
			if r.Verdict != checks.Fail {
				t.Fatalf("verdict %s, want fail", r.Verdict)
			}
			if !strings.Contains(strings.Join(r.Observations, "\n"), tc.want) {
				t.Errorf("problems %v lack %q", r.Observations, tc.want)
			}
		})
	}
}

func TestPlanChanges(t *testing.T) {
	if _, err := PlanChanges([]byte("{")); err == nil {
		t.Error("invalid output accepted")
	}
}

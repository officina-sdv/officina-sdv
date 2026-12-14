// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package drift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeLab lists every hand-made change and restores it unless a field
// breaks it.
type fakeLab struct {
	changed     map[Kind]bool
	unlisted    Kind // plan does not list this change
	notRestored Kind // apply does not restore this change
	noSelfHeal  bool
	applyExit   int
	unavailable bool
	applied     bool
}

func newFake() *fakeLab { return &fakeLab{changed: map[Kind]bool{}} }

func (f *fakeLab) Make(_ context.Context, k Kind) (Change, error) {
	if f.unavailable && k == HelmValue {
		return Change{}, needs("Helm")
	}
	f.changed[k] = true
	return Change{Kind: k, Object: string(k) + " object", Match: string(k)}, nil
}

func (f *fakeLab) Plan(context.Context) (labkit.DeployerResult, error) {
	var drift []Entry
	for k := range f.changed {
		if k != f.unlisted {
			drift = append(drift, Entry{Layer: "infrastructure", Stage: "stage2", Resource: "x." + string(k)})
		}
	}
	b, _ := json.Marshal(map[string]any{"drift": drift})
	return labkit.DeployerResult{Stdout: b}, nil
}

func (f *fakeLab) Apply(context.Context) (labkit.DeployerResult, error) {
	f.applied = true
	return labkit.DeployerResult{ExitCode: f.applyExit}, nil
}

func (f *fakeLab) Restored(_ context.Context, c Change) (bool, error) {
	if c.Kind == GitOpsNetworkPolicy {
		return !f.noSelfHeal, nil
	}
	return f.applied && c.Kind != f.notRestored, nil
}

func evalFake(t *testing.T, f *fakeLab) checks.Report {
	t.Helper()
	r, err := Evaluate(context.Background(), f, 5*time.Millisecond, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDriftPasses(t *testing.T) {
	r := evalFake(t, newFake())
	if r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
}

func TestDriftFailures(t *testing.T) {
	cases := map[string]struct {
		breakIt func(f *fakeLab)
		want    string
	}{
		"node label not listed":   {func(f *fakeLab) { f.unlisted = NodeLabel }, "does not list"},
		"policy not restored":     {func(f *fakeLab) { f.notRestored = DeployerPolicy }, "did not restore"},
		"no self-heal":            {func(f *fakeLab) { f.noSelfHeal = true }, "self-heal"},
		"apply fails":             {func(f *fakeLab) { f.applyExit = 1 }, "apply exited 1"},
		"Helm change unavailable": {func(f *fakeLab) { f.unavailable = true }, "needs Helm"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake()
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

// A GitOps-owned object that self-heal restored before the plan need not
// be listed as drift.
func TestSelfHealedObjectNeedNotBeListed(t *testing.T) {
	f := newFake()
	f.unlisted = GitOpsNetworkPolicy
	if r := evalFake(t, f); r.Verdict != checks.Pass {
		t.Errorf("verdict %s: %v", r.Verdict, r.Observations)
	}
}

func TestParseDrift(t *testing.T) {
	if _, err := ParseDrift([]byte("{")); err == nil {
		t.Error("invalid output accepted")
	}
	d, err := ParseDrift([]byte(`{"drift": [{"layer": "infrastructure", "stage": "stage1", "resource": "node1/node_pools : Label the node"}]}`))
	if err != nil || len(d) != 1 || !listed(Change{Match: "node1/"}, d) || d[0].String() != "infrastructure stage1 node1/node_pools : Label the node" {
		t.Errorf("drift %v, err %v", d, err)
	}
}

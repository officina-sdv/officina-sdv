// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

const samples = "../../../conformance/testdata/plan"

const revision = "0123456789abcdef0123456789abcdef01234567"

func header() planner.Header {
	return planner.Header{
		RunID:          "01JBQ5X3Z9K8M2N4P6R7T0V1W2",
		LabName:        "lab1",
		GitRevision:    revision,
		DeployerDigest: "sha256:" + strings.Repeat("d", 64),
		ConfigHash:     "sha256:" + strings.Repeat("c", 64),
		Operator:       planner.Operator{Username: "jdoe", Verified: false, OSUser: "officina", DeclaredName: "jdoe"},
	}
}

// expected is the expected.yaml of a sample directory. A reason, when given,
// must match exactly; reasonPrefix must start the reason. Every change must
// carry a non-empty reason.
type expected struct {
	ChangeCount    int `json:"changeCount"`
	Infrastructure []struct {
		Stage        string `json:"stage"`
		Resource     string `json:"resource"`
		Action       string `json:"action"`
		Reason       string `json:"reason"`
		ReasonPrefix string `json:"reasonPrefix"`
	} `json:"infrastructure"`
	GitOps []struct {
		Application  string `json:"application"`
		Resource     string `json:"resource"`
		Action       string `json:"action"`
		Reason       string `json:"reason"`
		ReasonPrefix string `json:"reasonPrefix"`
	} `json:"gitops"`
	Drift []struct {
		Layer       string `json:"layer"`
		Stage       string `json:"stage"`
		Application string `json:"application"`
		Resource    string `json:"resource"`
	} `json:"drift"`
}

func loadExpected(t *testing.T, dir string) expected {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "expected.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var e expected
	if err := yaml.UnmarshalStrict(data, &e); err != nil {
		t.Fatalf("expected.yaml: %v", err)
	}
	return e
}

func build(t *testing.T, scenario string, env planner.Environment) *planner.Plan {
	t.Helper()
	src, err := planner.LoadSamples(filepath.Join(samples, scenario))
	if err != nil {
		t.Fatalf("load samples: %v", err)
	}
	p, err := planner.Build(header(), env, src)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	return p
}

func checkReason(t *testing.T, what, got, exact, prefix string) {
	t.Helper()
	switch {
	case got == "":
		t.Errorf("%s: empty reason", what)
	case exact != "" && got != exact:
		t.Errorf("%s: reason %q, want %q", what, got, exact)
	case prefix != "" && !strings.HasPrefix(got, prefix):
		t.Errorf("%s: reason %q, want prefix %q", what, got, prefix)
	}
}

func sortedKeys(keys []string) []string {
	sort.Strings(keys)
	return keys
}

func TestPlanSamples(t *testing.T) {
	for _, scenario := range []string{"fresh", "zero-change", "one-change", "drift"} {
		t.Run(scenario, func(t *testing.T) {
			e := loadExpected(t, filepath.Join(samples, scenario))
			p := build(t, scenario, planner.Environment{})

			if p.ChangeCount != e.ChangeCount {
				t.Errorf("changeCount %d, want %d", p.ChangeCount, e.ChangeCount)
			}
			if n := len(p.Infrastructure.Changes) + len(p.GitOps.Changes); p.ChangeCount != n {
				t.Errorf("changeCount %d is not the number of changes %d", p.ChangeCount, n)
			}

			var got, want []string
			for _, c := range p.Infrastructure.Changes {
				got = append(got, fmt.Sprintf("%s|%s|%s", c.Stage, c.Resource, c.Action))
				if !slices.Contains([]string{"create", "update", "delete", "replace"}, c.Action) {
					t.Errorf("infrastructure change %s: action %q", c.Resource, c.Action)
				}
			}
			for _, w := range e.Infrastructure {
				key := fmt.Sprintf("%s|%s|%s", w.Stage, w.Resource, w.Action)
				want = append(want, key)
				for _, c := range p.Infrastructure.Changes {
					if fmt.Sprintf("%s|%s|%s", c.Stage, c.Resource, c.Action) == key {
						checkReason(t, key, c.Reason, w.Reason, w.ReasonPrefix)
					}
				}
			}
			if !slices.Equal(sortedKeys(got), sortedKeys(want)) {
				t.Errorf("infrastructure changes\n got %q\nwant %q", got, want)
			}

			got, want = nil, nil
			for _, c := range p.GitOps.Changes {
				got = append(got, fmt.Sprintf("%s|%s|%s", c.Application, c.Resource, c.Action))
			}
			for _, w := range e.GitOps {
				key := fmt.Sprintf("%s|%s|%s", w.Application, w.Resource, w.Action)
				want = append(want, key)
				for _, c := range p.GitOps.Changes {
					if fmt.Sprintf("%s|%s|%s", c.Application, c.Resource, c.Action) == key {
						checkReason(t, key, c.Reason, w.Reason, w.ReasonPrefix)
					}
				}
			}
			if !slices.Equal(sortedKeys(got), sortedKeys(want)) {
				t.Errorf("gitops changes\n got %q\nwant %q", got, want)
			}

			got, want = nil, nil
			for _, d := range p.Drift {
				got = append(got, fmt.Sprintf("%s|%s|%s|%s", d.Layer, d.Stage, d.Application, d.Resource))
			}
			for _, w := range e.Drift {
				want = append(want, fmt.Sprintf("%s|%s|%s|%s", w.Layer, w.Stage, w.Application, w.Resource))
			}
			if !slices.Equal(sortedKeys(got), sortedKeys(want)) {
				t.Errorf("drift\n got %q\nwant %q", got, want)
			}
		})
	}
}

func TestFreshLabListsApplicationsToBeCreated(t *testing.T) {
	p := build(t, "fresh", planner.Environment{})
	if len(p.GitOps.Changes) == 0 {
		t.Fatal("a fresh lab lists no GitOps applications")
	}
	for _, c := range p.GitOps.Changes {
		if c.Action != "create" || c.Reason != "to be created" || !strings.HasPrefix(c.Resource, "Application/") {
			t.Errorf("fresh lab GitOps change %+v, want an Application to be created", c)
		}
	}
	for _, c := range p.Infrastructure.Changes {
		if c.Action != "create" {
			t.Errorf("fresh lab infrastructure change %+v is not a creation", c)
		}
	}
}

func TestPlanJSONOutput(t *testing.T) {
	env := planner.Environment{
		Preflight: []planner.CheckResult{
			{Name: "preflight.clock", Verdict: "warn", Details: map[string]any{"maxOffsetMs": 1500}},
			{Name: "preflight.timesync", Verdict: "fail", Details: map[string]any{"server": "node2"}},
		},
		Warnings:      []planner.Warning{{Name: "preflight.clock", Message: "clock offset 1.5 s between node1 and node2"}},
		ApplyBlockers: []planner.Blocker{{Name: "preflight.timesync", Reason: "time synchronisation is not running on node2"}},
	}
	p := build(t, "one-change", env)
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	want := []string{"applyBlockers", "changeCount", "configHash", "deployerDigest", "drift", "gitRevision",
		"gitops", "infrastructure", "labName", "operator", "preflight", "runId", "warnings"}
	if !slices.Equal(sortedKeys(keys), want) {
		t.Fatalf("plan keys %v, want %v", keys, want)
	}
	if doc["runId"] != "01JBQ5X3Z9K8M2N4P6R7T0V1W2" || doc["labName"] != "lab1" || doc["gitRevision"] != revision {
		t.Errorf("header: %s", data)
	}
	if doc["changeCount"] != float64(1) {
		t.Errorf("changeCount %v", doc["changeCount"])
	}
	op, _ := doc["operator"].(map[string]any)
	if op["username"] != "jdoe" || op["verified"] != false || op["osUser"] != "officina" || op["declaredName"] != "jdoe" {
		t.Errorf("operator %v", op)
	}
	infra, _ := doc["infrastructure"].(map[string]any)
	if c, ok := infra["changes"].([]any); !ok || len(c) != 0 {
		t.Errorf("infrastructure.changes must be an empty array, got %v", infra["changes"])
	}
	gitops, _ := doc["gitops"].(map[string]any)
	changes, _ := gitops["changes"].([]any)
	if len(changes) != 1 {
		t.Fatalf("gitops.changes %v", gitops["changes"])
	}
	c := changes[0].(map[string]any)
	if c["application"] != "officina-sdv" || c["resource"] != "Application/handshake" || c["action"] != "update" || c["reason"] != "config: administrator.email" {
		t.Errorf("gitops change %v", c)
	}
	if d, ok := doc["drift"].([]any); !ok || len(d) != 0 {
		t.Errorf("drift must be an empty array, got %v", doc["drift"])
	}
	pre, _ := doc["preflight"].([]any)
	if len(pre) != 2 {
		t.Fatalf("preflight %v", doc["preflight"])
	}
	if r := pre[0].(map[string]any); r["name"] != "preflight.clock" || r["verdict"] != "warn" || r["details"].(map[string]any)["maxOffsetMs"] != float64(1500) {
		t.Errorf("preflight result %v", r)
	}
	blockers, _ := doc["applyBlockers"].([]any)
	if len(blockers) != 1 || blockers[0].(map[string]any)["name"] != "preflight.timesync" || blockers[0].(map[string]any)["reason"] == "" {
		t.Errorf("applyBlockers %v", doc["applyBlockers"])
	}
	warnings, _ := doc["warnings"].([]any)
	if len(warnings) != 1 || warnings[0].(map[string]any)["name"] != "preflight.clock" || warnings[0].(map[string]any)["message"] == "" {
		t.Errorf("warnings %v", doc["warnings"])
	}
}

func TestEmptyListsAreArrays(t *testing.T) {
	data, err := json.Marshal(build(t, "zero-change", planner.Environment{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{`"drift":[]`, `"applyBlockers":[]`, `"warnings":[]`, `"preflight":[]`,
		`"infrastructure":{"changes":[]}`, `"gitops":{"changes":[]}`, `"changeCount":0`} {
		if !strings.Contains(string(data), k) {
			t.Errorf("zero-change plan lacks %s: %s", k, data)
		}
	}
}

func TestLoadSamplesErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tofu-stage2.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := planner.LoadSamples(dir); err == nil {
		t.Error("a malformed OpenTofu plan was accepted")
	}
	if _, err := planner.LoadSamples(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing sample directory was accepted")
	}
}

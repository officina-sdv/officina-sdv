// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// conf.docs-commands confirms checks of the same run, so it runs after
// every other selected check, whatever order the command line names.
func TestDocsCommandsRunsLast(t *testing.T) {
	h := newHarness(t)
	h.app.registry.MustRegister(checks.Check{Name: "conf.docs-commands", Suite: checks.SuiteConformance,
		Run: func(context.Context, *checks.Env) (checks.Report, error) {
			return checks.Report{Verdict: checks.Pass}, nil
		}})
	sel, err := h.app.selectChecks([]string{"conformance", "offline"}, []string{"smoke.fake"})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range sel {
		names = append(names, c.Name)
	}
	if names[len(names)-1] != "conf.docs-commands" || !slices.Contains(names, "ci.one") || !slices.Contains(names, "smoke.fake") {
		t.Errorf("order %v, want conf.docs-commands last", names)
	}
}

// Every check sees the results of the checks that ran before it in the
// same run.
func TestChecksSeeEarlierResults(t *testing.T) {
	h := newHarness(t)
	var seen []string
	h.app.registry.MustRegister(checks.Check{Name: "ci.zz-last", Suite: checks.SuiteOffline,
		Run: func(_ context.Context, env *checks.Env) (checks.Report, error) {
			for _, r := range env.EarlierResults() {
				seen = append(seen, r.Name+"="+string(r.Verdict))
			}
			return checks.Report{Verdict: checks.Pass}, nil
		}})
	h.verdicts["ci.two"] = checks.Fail
	h.run("run", "--local", "ci.one", "ci.two", "ci.zz-last", "--state", h.state)
	if !slices.Equal(seen, []string{"ci.one=pass", "ci.two=fail"}) {
		t.Errorf("earlier results %v", seen)
	}
}

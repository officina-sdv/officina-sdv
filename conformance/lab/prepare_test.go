// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// The runner calls a check's preparation right before the check, with the
// results of the checks that ran before it; the options it returns reach
// that check only, and its cleanup runs after the check.
func TestPreparationRunsBeforeItsCheck(t *testing.T) {
	h := newHarness(t)
	var seen []string
	var cleaned, checkSawOption bool
	h.app.registry.MustRegister(checks.Check{Name: "ci.zz-prepared", Suite: checks.SuiteOffline,
		Run: func(_ context.Context, env *checks.Env) (checks.Report, error) {
			checkSawOption = env.Option("prepared-dir") == "/prepared"
			if cleaned {
				t.Error("cleanup ran before the check")
			}
			return checks.Report{Verdict: checks.Pass}, nil
		}})
	if err := h.app.registry.RegisterPreparation("ci.zz-prepared", func(_ context.Context, env *checks.Env) (map[string]string, func(), error) {
		for _, r := range env.EarlierResults() {
			seen = append(seen, r.Name)
		}
		return map[string]string{"prepared-dir": "/prepared"}, func() { cleaned = true }, nil
	}); err != nil {
		t.Fatal(err)
	}
	if code := h.run("run", "--local", "ci.one", "ci.two", "ci.zz-prepared", "--state", h.state); code != exitPass {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	if !slices.Equal(seen, []string{"ci.one", "ci.two"}) {
		t.Errorf("the preparation saw %v, want the earlier checks", seen)
	}
	if !checkSawOption || !cleaned {
		t.Errorf("option passed %t, cleanup ran %t", checkSawOption, cleaned)
	}
	for _, other := range []string{"ci.one", "ci.two"} {
		if _, ok := h.options[other]["prepared-dir"]; ok {
			t.Errorf("%s received the prepared option", other)
		}
	}
}

// A preparation that fails gives its check the verdict error, naming the
// preparation, and the check does not run.
func TestFailedPreparationIsAnError(t *testing.T) {
	h := newHarness(t)
	if err := h.app.registry.RegisterPreparation("ci.two", func(context.Context, *checks.Env) (map[string]string, func(), error) {
		return nil, nil, errors.New("no prepared directory")
	}); err != nil {
		t.Fatal(err)
	}
	h.run("run", "--local", "ci.one", "ci.two", "--state", h.state)
	if h.ran["ci.two"] != 0 {
		t.Error("the check ran after its preparation failed")
	}
	recs := h.records()
	if len(recs) != 1 {
		t.Fatalf("%d records", len(recs))
	}
	for _, s := range recs[0].Suites {
		for _, c := range s.Checks {
			if c.Name != "ci.two" {
				continue
			}
			if c.Verdict != checks.Error || !strings.Contains(strings.Join(c.Observations, "\n"), "preparation") {
				t.Errorf("ci.two: verdict %s, observations %v", c.Verdict, c.Observations)
			}
			return
		}
	}
	t.Error("ci.two has no result")
}

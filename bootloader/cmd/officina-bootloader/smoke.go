// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
)

// smokeDocument is the JSON output of smoke.
type smokeDocument struct {
	RunID   string `json:"runId"`
	Verdict string `json:"verdict"`
}

// runSmokeCommand runs the smoke suite against the running lab and prints
// its verdict. It writes no evidence record and uploads no pending one;
// only apply does. It exits 5 when a smoke check fails.
func runSmokeCommand(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
	s, err := startSession(ctx, d, g, self, "smoke")
	if err != nil {
		return err
	}
	if s.fresh() {
		return &exitError{code: exitEnvironment, name: "cluster-unreachable", msg: "smoke: the lab has no cluster yet"}
	}
	if s.d.runSmoke == nil {
		return &exitError{code: exitInternal, name: "internal", msg: "smoke: no smoke suite in this build"}
	}
	start, err := s.run.Start(s.d.now())
	if err != nil {
		return &exitError{code: exitInternal, name: "internal", msg: err.Error()}
	}
	s.events = append([]audit.Event{start}, s.events...)
	outcome, runErr := s.d.runSmoke(ctx, s.smokeInput(ctx))
	passed := outcome.Passed
	result := audit.ResultSuccess
	if runErr != nil || !passed {
		result = audit.ResultFailure
	}
	s.events = append(s.events, s.run.End(s.d.now(), result))
	s.spoolEvents()
	if runErr != nil {
		return &exitError{code: exitInternal, name: "smoke-error", msg: "smoke: " + runErr.Error()}
	}
	verdict := "pass"
	if !passed {
		verdict = "fail"
	}
	if g.output == "json" {
		enc := json.NewEncoder(s.d.stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(smokeDocument{RunID: s.runID, Verdict: verdict}); err != nil {
			return &exitError{code: exitInternal, name: "output", msg: err.Error()}
		}
	} else {
		_, _ = fmt.Fprintf(s.d.stdout, "smoke %s: %s\n", s.runID, verdict)
	}
	if !passed {
		return &exitError{code: exitSmokeOrDeviation, name: "smoke-failed", msg: "smoke: at least one smoke check failed", quiet: g.output == "json"}
	}
	return nil
}

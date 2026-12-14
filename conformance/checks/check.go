// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Suite is the suite a check belongs to.
type Suite string

const (
	// SuiteSmoke holds the smoke checks (names smoke.*), run after every apply.
	SuiteSmoke Suite = "smoke"
	// SuiteConformance holds the conformance scenarios (names conf.*).
	SuiteConformance Suite = "conformance"
	// SuiteOffline holds the offline checks (names ci.*), run without a lab.
	SuiteOffline Suite = "offline"
)

// Verdict is the outcome of one check.
type Verdict string

const (
	// Pass means the check passed.
	Pass Verdict = "pass"
	// Fail means the check ran and found the lab or the repository wrong.
	Fail Verdict = "fail"
	// Error means the check could not run, for example because its target was
	// unreachable. It counts as not passing.
	Error Verdict = "error"
)

// Passing reports whether the verdict counts as passing.
func (v Verdict) Passing() bool { return v == Pass }

// Result is the result of one check, in the format shared by every record.
type Result struct {
	Name         string         `json:"name"`
	Suite        Suite          `json:"suite"`
	Verdict      Verdict        `json:"verdict"`
	StartedAt    time.Time      `json:"startedAt"`
	EndedAt      time.Time      `json:"endedAt"`
	Details      map[string]any `json:"details,omitempty"`
	Observations []string       `json:"observations,omitempty"`
}

// Report is what a check's run function returns when it could run.
// Its verdict is Pass or Fail; a run that cannot complete returns an error.
type Report struct {
	Verdict      Verdict
	Details      map[string]any
	Observations []string
}

// RunFunc runs a check. An error means the check could not complete; its
// verdict is then Error.
type RunFunc func(ctx context.Context, env *Env) (Report, error)

// Check is the registration of one check: its public name, its suite and its
// run function, and nothing else.
type Check struct {
	Name  string
	Suite Suite
	Run   RunFunc
	// NeedsServers declares that the check needs the lab's servers (the
	// lab driver: SSH faults, power, snapshots, egress blocks); it does
	// not apply on an existing cluster.
	NeedsServers bool
}

// UnreachableError reports a target that a check could not reach.
type UnreachableError struct {
	Target string
	Err    error
}

func (e *UnreachableError) Error() string {
	return fmt.Sprintf("%s unreachable: %v", e.Target, e.Err)
}

func (e *UnreachableError) Unwrap() error { return e.Err }

// Unreachable wraps err as an unreachable target.
func Unreachable(target string, err error) error {
	return &UnreachableError{Target: target, Err: err}
}

// Execute runs one check and returns its result. A run function that returns
// an error, panics, or reports a verdict other than pass or fail yields Error.
func Execute(ctx context.Context, c Check, env *Env) (res Result) {
	if env == nil {
		env = &Env{}
	}
	res = Result{Name: c.Name, Suite: c.Suite, StartedAt: time.Now().UTC()}
	defer func() {
		if p := recover(); p != nil {
			res.Verdict = Error
			res.Observations = append(res.Observations, fmt.Sprintf("check panicked: %v", p))
		}
		res.EndedAt = time.Now().UTC()
	}()
	if c.Run == nil {
		res.Verdict = Error
		res.Observations = []string{"check has no run function"}
		return res
	}
	rep, err := c.Run(ctx, env)
	res.Details = rep.Details
	res.Observations = rep.Observations
	switch {
	case err != nil:
		res.Verdict = Error
		var ue *UnreachableError
		if errors.As(err, &ue) {
			res.Observations = append(res.Observations, "unreachable target: "+ue.Error())
		} else {
			res.Observations = append(res.Observations, "check error: "+err.Error())
		}
	case rep.Verdict == Pass || rep.Verdict == Fail:
		res.Verdict = rep.Verdict
	default:
		res.Verdict = Error
		res.Observations = append(res.Observations, fmt.Sprintf("check reported verdict %q", rep.Verdict))
	}
	return res
}

// SmokeResult is the result of the smoke suite. Its verdict is pass only if
// every check passed.
type SmokeResult struct {
	Verdict Verdict  `json:"verdict"`
	Checks  []Result `json:"checks"`
}

// Summarize builds the suite result of a set of check results. An empty set
// does not pass.
func Summarize(results []Result) SmokeResult {
	v := Pass
	if len(results) == 0 {
		v = Fail
	}
	for _, r := range results {
		if !r.Verdict.Passing() {
			v = Fail
		}
	}
	if results == nil {
		results = []Result{}
	}
	return SmokeResult{Verdict: v, Checks: results}
}

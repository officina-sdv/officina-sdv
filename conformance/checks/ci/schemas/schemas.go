// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package schemas is the offline check ci.schemas: the public schemas compile
// and every fixture validates with its expected outcome.
package schemas

import (
	"context"
	"errors"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/gotest"
)

// Name is the public name of the check.
const Name = "ci.schemas"

func init() {
	checks.Register(checks.Check{Name: Name, Suite: checks.SuiteOffline, Run: run})
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	if env.RepoRoot == "" {
		return checks.Report{}, errors.New("no repository root")
	}
	res, err := gotest.Go(ctx, env.RepoRoot, "-count=1", "./bootloader/internal/schemas/...")
	if err != nil {
		return checks.Report{}, err
	}
	rep := checks.Report{Verdict: checks.Pass, Details: map[string]any{"tests": res.Tests}}
	if !res.ExitOK {
		rep.Verdict = checks.Fail
		rep.Observations = res.Failed()
	}
	return rep, nil
}

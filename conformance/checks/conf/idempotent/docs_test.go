// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package idempotent

import (
	"context"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// RunDocumented answers the documented plan with the plan of the unchanged
// lab.
func (f *fakeLab) RunDocumented(ctx context.Context, form string, _ confkit.DocsInput) (labkit.DeployerResult, error) {
	if confkittest.DeployerArgs(form, nil)[0] == "plan" {
		return f.Plan(ctx, Original)
	}
	return labkit.DeployerResult{ExitCode: 1}, nil
}

// The scenario first runs the documented plan of the unchanged lab.
func TestIdempotentRunsTheDocumentedPlan(t *testing.T) {
	rep, err := Evaluate(context.Background(), newFake())
	if err != nil {
		t.Fatal(err)
	}
	confkittest.RequireForms(t, rep, DocsCommands)
}

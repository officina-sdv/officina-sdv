// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package drift

import (
	"context"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// RunDocumented answers the documented apply like the fake's own.
func (f *fakeLab) RunDocumented(ctx context.Context, form string, _ confkit.DocsInput) (labkit.DeployerResult, error) {
	if confkittest.DeployerArgs(form, nil)[0] == "apply" {
		return f.Apply(ctx)
	}
	return labkit.DeployerResult{}, nil
}

// The apply that restores the drift is the documented one.
func TestDriftRunsTheDocumentedApply(t *testing.T) {
	f := newFake()
	r := evalFake(t, f)
	if r.Verdict != checks.Pass || !f.applied {
		t.Fatalf("verdict %s, applied %t: %v", r.Verdict, f.applied, r.Observations)
	}
	confkittest.RequireForms(t, r, DocsCommands)

	failing := newFake()
	failing.applyExit = 1
	if r := evalFake(t, failing); len(confkittest.ReportedForms(r)) != 0 {
		t.Errorf("a failing apply was reported as run: %v", confkittest.ReportedForms(r))
	}
}

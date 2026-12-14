// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package installtime

import (
	"context"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// RunDocumented answers a documented deployer command like the lab's own.
func (l *simLab) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return l.Run(ctx, nil, confkittest.DeployerArgs(form, in.Values)...)
}

// Every fresh install's apply is the documented first apply.
func TestInstallRunsTheDocumentedApply(t *testing.T) {
	l := &simLab{profile: PhysicalProfile, took: 5 * 60 * 60 * 1e9}
	rep, err := Evaluate(context.Background(), l, MaxDuration)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)
}

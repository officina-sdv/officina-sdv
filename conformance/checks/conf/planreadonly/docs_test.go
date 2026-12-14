// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planreadonly

import (
	"context"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// RunDocumented answers a documented plan like the lab's own.
func (l *simLab) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return l.Run(ctx, nil, confkittest.DeployerArgs(form, in.Values)...)
}

// Every plan of the scenario is a documented plan: the two forms of a fresh
// lab, and on an installed lab all five, the unverified-identity one with
// the identity provider blocked.
func TestPlansAreTheDocumentedOnes(t *testing.T) {
	fresh := &simLab{}
	rep := evaluate(t, fresh)
	if rep.Verdict != checks.Pass {
		t.Fatalf("fresh: verdict %s: %v", rep.Verdict, rep.Observations)
	}
	confkittest.RequireForms(t, rep, []string{FormPlanOperator, FormPlanOperatorJSON})

	installed := &simLab{installed: true}
	rep = evaluate(t, installed)
	if rep.Verdict != checks.Pass {
		t.Fatalf("installed: verdict %s: %v", rep.Verdict, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)
	if installed.alerts != 1 || installed.blocked {
		t.Errorf("unverified plans %d, identity provider still blocked %t", installed.alerts, installed.blocked)
	}
}

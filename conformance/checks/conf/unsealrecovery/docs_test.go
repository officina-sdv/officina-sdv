// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package unsealrecovery

import (
	"context"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// RunDocumented answers the documented recover-unseal-key with the lines
// typed at its terminal, and the documented smoke with the fake's state.
func (f *fakeSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	switch confkittest.DeployerArgs(form, nil)[0] {
	case "recover-unseal-key":
		return f.Recover(ctx, strings.Split(strings.TrimSuffix(in.Stdin, "\n"), "\n"))
	case "smoke":
		if f.sealed {
			return labkit.DeployerResult{ExitCode: 5}, nil
		}
		return labkit.DeployerResult{}, nil
	}
	return labkit.DeployerResult{ExitCode: 1}, nil
}

// Both documented recover-unseal-key forms and the documented smoke run:
// the refused recovery share, the accepted unseal-key shares, the check.
func TestRecoveryRunsTheDocumentedCommands(t *testing.T) {
	rep, err := Evaluate(context.Background(), &fakeSource{})
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)
	rep, _ = Evaluate(context.Background(), &fakeSource{acceptsWrong: true})
	if got := confkittest.ReportedForms(rep); len(got) == len(DocsCommands) {
		t.Errorf("a recovery that accepted the wrong set reported every form: %v", got)
	}
}

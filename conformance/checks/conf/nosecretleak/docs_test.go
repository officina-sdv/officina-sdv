// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package nosecretleak

import (
	"context"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// RunDocumented moves the hand-over file off the state volume for the
// documented mv.
func (f *fakeSource) RunDocumented(_ context.Context, form string, _ confkit.DocsInput) (labkit.DeployerResult, error) {
	if strings.HasPrefix(form, "mv state/handover/") {
		f.handover = false
		return labkit.DeployerResult{}, nil
	}
	return labkit.DeployerResult{ExitCode: 1}, nil
}

// RestoreHandover puts the hand-over file back.
func (f *fakeSource) RestoreHandover() error {
	f.handover = true
	return nil
}

// On a first install the hand-over file is moved off the state volume with
// the documented command, and put back afterwards.
func TestHandoverMovedWithTheDocumentedCommand(t *testing.T) {
	f := &fakeSource{firstInstall: true, handover: true}
	rep, err := Evaluate(context.Background(), f, NewCanary())
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)
	if !f.handover {
		t.Error("the hand-over file was not restored")
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package keycloakbreakglass

import (
	"context"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// RunDocumented answers both documented break-glass forms like the fake's
// Issue: the verified one, and the unverified one with the operator and the
// reason given as its placeholder values.
func (f *fakeKeycloak) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	var u *Unverified
	switch form {
	case FormIssue:
	case FormIssueUnverified:
		u = &Unverified{Operator: in.Values["<your name>"], Reason: in.Values["<why the identity provider cannot be used>"]}
		if u.Operator == "" || u.Reason == "" {
			return labkit.DeployerResult{ExitCode: 2}, nil
		}
	default:
		return labkit.DeployerResult{ExitCode: 1}, nil
	}
	r, err := f.Issue(ctx, u)
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	out := ""
	if r.Password != "" {
		out = "\nbreak-glass password of keycloak break-glass, valid for one sign-in (shown once):\n" + r.Password + "\n\n"
	}
	return labkit.DeployerResult{ExitCode: r.ExitCode, Stdout: []byte(out)}, nil
}

// Every password is issued with a documented break-glass command; the
// unverified form counts once the identity-provider check failed and the
// command was accepted.
func TestKeycloakRunsTheDocumentedCommands(t *testing.T) {
	rep, err := Evaluate(context.Background(), newFake(), "01M6RUN")
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)

	always := newFake()
	always.acceptAlways = true
	rep, _ = Evaluate(context.Background(), always, "01M6RUN")
	if rep.Verdict != checks.Fail {
		t.Errorf("an unverified issue accepted with the client enabled: verdict %s", rep.Verdict)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harborbreakglass

import (
	"context"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// RunDocumented shows a password for the documented break-glass command and
// answers the documented registry API call with the typed password.
func (f *fakeRegistry) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	switch form {
	case FormIssue:
		pw, err := f.Issue(ctx)
		if err != nil {
			return labkit.DeployerResult{}, err
		}
		return labkit.DeployerResult{Stdout: []byte("\nbreak-glass password of harbor admin, valid for one sign-in (shown once):\n" + pw + "\n\n")}, nil
	case DocumentedCommand:
		if in.Values["<zone>"] != "" {
			return labkit.DeployerResult{ExitCode: 1}, nil // the lab's zone, not the scenario's
		}
		ok, err := f.LoginDocumented(ctx, strings.TrimSpace(in.Stdin))
		if err != nil || !ok {
			return labkit.DeployerResult{Stdout: []byte(`{"errors":[{"code":"UNAUTHORIZED"}]}`)}, err
		}
		return labkit.DeployerResult{Stdout: []byte(`Enter host password for user 'admin':` + "\n" + `{"user_id":1,"username":"admin"}`)}, nil
	}
	return labkit.DeployerResult{ExitCode: 1}, nil
}

// RunDocumented answers the registry API call with the stale registry's
// login.
func (s staleRegistry) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	if form == DocumentedCommand {
		if ok, _ := s.LoginDocumented(ctx, strings.TrimSpace(in.Stdin)); ok {
			return labkit.DeployerResult{Stdout: []byte(`{"user_id":1,"username":"admin"}`)}, nil
		}
		return labkit.DeployerResult{Stdout: []byte(`{"errors":[{"code":"UNAUTHORIZED"}]}`)}, nil
	}
	return s.fakeRegistry.RunDocumented(ctx, form, in)
}

// The passwords come from the documented break-glass command and the login
// from outside the cluster is the documented registry API call; an old
// password does not count as a documented login.
func TestHarborRunsTheDocumentedCommands(t *testing.T) {
	f := newFake()
	rep, err := Evaluate(context.Background(), f)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)
	if len(f.issued) != 3 {
		t.Errorf("issued %d passwords, want 3", len(f.issued))
	}
}

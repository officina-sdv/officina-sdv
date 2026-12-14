// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package argocdsso

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeArgoCD signs in through the browser flow unless a field breaks it.
type fakeArgoCD struct {
	loginExit int
	noToken   bool
	apps      []string
	cleaned   bool
	forms     []string
	users     []string
}

func newFake() *fakeArgoCD { return &fakeArgoCD{apps: []string{"officina-sdv", "admission"}} }

func (f *fakeArgoCD) LoginInput() (confkit.DocsInput, func(), error) {
	return confkit.DocsInput{Env: []string{"HOME=/tmp/argocd-home"}}, func() { f.cleaned = true }, nil
}

func (f *fakeArgoCD) RunDocumented(_ context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	f.forms = append(f.forms, form)
	f.users = append(f.users, in.User)
	return labkit.DeployerResult{ExitCode: f.loginExit, Stdout: []byte("'smoke-officina-viewer' logged in successfully\n")}, nil
}

func (f *fakeArgoCD) Token(in confkit.DocsInput) (string, error) {
	if f.noToken || len(in.Env) == 0 {
		return "", nil
	}
	return "argocd-token-value", nil
}

func (f *fakeArgoCD) Applications(_ context.Context, token string) ([]string, error) {
	if token != "argocd-token-value" {
		return nil, errors.New("unauthorized")
	}
	return f.apps, nil
}

func evaluate(t *testing.T, f *fakeArgoCD) (checks.Report, *checks.Share) {
	t.Helper()
	share := checks.NewShare()
	rep, err := Evaluate(context.Background(), f, share)
	if err != nil {
		t.Fatal(err)
	}
	return rep, share
}

// The documented login runs as the smoke viewer; its token lists the
// applications and is handed to later checks of the run.
func TestArgoCDSignInPasses(t *testing.T) {
	f := newFake()
	rep, share := evaluate(t, f)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)
	if len(f.forms) != 1 || f.forms[0] != FormLogin || f.users[0] != confkit.UserViewer {
		t.Errorf("ran %q as %q", f.forms, f.users)
	}
	if v, ok := share.Get(checks.ShareArgoCDToken); !ok || string(v) != "argocd-token-value" {
		t.Errorf("token in the run share %q, %t", v, ok)
	}
	if !f.cleaned {
		t.Error("the login's home directory was not removed")
	}
	for _, o := range rep.Observations {
		if strings.Contains(o, "argocd-token-value") {
			t.Error("an observation holds the token")
		}
	}
}

func TestArgoCDSignInFailures(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(*fakeArgoCD)
		want    string
	}{
		"login refused": {func(f *fakeArgoCD) { f.loginExit = 20 }, "exited 20"},
		"no token":      {func(f *fakeArgoCD) { f.noToken = true }, "no token"},
		"no root app":   {func(f *fakeArgoCD) { f.apps = []string{"admission"} }, "officina-sdv"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			c.breakIt(f)
			rep, share := evaluate(t, f)
			if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, %v; want fail with %q", rep.Verdict, rep.Observations, c.want)
			}
			if len(confkittest.ReportedForms(rep)) != 0 {
				t.Errorf("reported %v", confkittest.ReportedForms(rep))
			}
			if _, ok := share.Get(checks.ShareArgoCDToken); ok {
				t.Error("a token was shared after a failed sign-in")
			}
		})
	}
}

// Without a lab the scenario cannot run.
func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

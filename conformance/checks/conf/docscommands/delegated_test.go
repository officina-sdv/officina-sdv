// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// ranForms is the result of a scenario that passed and lists the documented
// command forms it ran.
func ranForms(name string, forms ...any) checks.Result {
	return checks.Result{Name: name, Verdict: checks.Pass, Details: map[string]any{"docsCommands": forms}}
}

// A delegated conf.* entry is confirmed by the forms its scenario reports it
// ran in this run; a marker in a test file is not enough for a scenario.
func TestDelegatedScenarioEntryNeedsTheReportedForm(t *testing.T) {
	login := "officina-bootloader login"
	setup := func(t *testing.T) *repo {
		r := newRepo(t)
		r.page("docs/user/using-the-lab.md", login)
		r.registry(entry(login, "docs/user/using-the-lab.md", "conf.operator-auth", "browser", false))
		r.write("conformance/checks/conf/fake/login_test.go", "package fake\n\n//"+"officina:docs-command conf.operator-auth "+login+"\n")
		return r
	}
	t.Run("reported as run", func(t *testing.T) {
		rep := evaluate(t, setup(t).in(&fakeShell{}, ranForms("conf.operator-auth", login)))
		if rep.Verdict != checks.Pass {
			t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
		}
	})
	t.Run("reported after a JSON round trip", func(t *testing.T) {
		rep := evaluate(t, setup(t).in(&fakeShell{}, checks.Result{Name: "conf.operator-auth", Verdict: checks.Pass,
			Details: map[string]any{"docsCommands": []string{"officina-bootloader   login"}}}))
		if rep.Verdict != checks.Pass {
			t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
		}
	})
	t.Run("marker only", func(t *testing.T) {
		rep := evaluate(t, setup(t).in(&fakeShell{}, passed("conf.operator-auth")...))
		if rep.Verdict != checks.Fail {
			t.Fatalf("verdict %s", rep.Verdict)
		}
		requireObservation(t, rep, "conf.operator-auth did not run this command form in this run")
	})
	t.Run("another form reported", func(t *testing.T) {
		rep := evaluate(t, setup(t).in(&fakeShell{}, ranForms("conf.operator-auth", "officina-bootloader login --print-token")))
		requireObservation(t, rep, "conf.operator-auth did not run this command form in this run")
	})
	t.Run("scenario failed", func(t *testing.T) {
		res := ranForms("conf.operator-auth", login)
		res.Verdict = checks.Fail
		rep := evaluate(t, setup(t).in(&fakeShell{}, res))
		requireObservation(t, rep, "conf.operator-auth did not pass")
	})
}

// Offline checks keep their test-file markers.
func TestContributorEntryUsesTheMarker(t *testing.T) {
	r := newRepo(t)
	r.page("docs/contributing.md", "make lint")
	r.registry(entry("make lint", "docs/contributing.md", "ci.lint", "none", false))
	if rep := evaluate(t, r.in(&fakeShell{}, passed("ci.lint")...)); rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

// An entry mapped to conf.docs-commands that it cannot run (here a browser
// sign-in) cannot be confirmed by the check itself.
func TestEntryDelegatedToItselfFails(t *testing.T) {
	cmd := "argocd login argocd.<zone> --sso --grpc-web"
	r := newRepo(t)
	r.page("docs/user/using-the-lab.md", cmd)
	r.registry(entry(cmd, "docs/user/using-the-lab.md", "conf.docs-commands", "browser", false,
		`subst:{"<zone>": "lab configuration lab.dnsZone"}`))
	rep := evaluate(t, r.in(&fakeShell{}))
	if rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s", rep.Verdict)
	}
	requireObservation(t, rep, "conf.docs-commands cannot confirm itself")
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/docscommands"
)

// repo is a temporary checkout with documentation pages, a registry and
// the offline checks' command-form markers.
type repo struct {
	t    *testing.T
	root string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	r := &repo{t: t, root: t.TempDir()}
	r.write("conformance/checks/conf/fake/fake_test.go", "package fake\n\n"+
		"//"+"officina:docs-command conf.destroy-guard officina-bootloader destroy --confirm-lab <lab name> --export-to <path>\n"+
		"//"+"officina:docs-command ci.lint make lint\n")
	return r
}

func (r *repo) write(rel, content string) {
	r.t.Helper()
	p := filepath.Join(r.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) page(rel string, blocks ...string) {
	var b strings.Builder
	b.WriteString("# Page\n\n")
	for _, blk := range blocks {
		b.WriteString("```sh\n" + blk + "\n```\n\n")
	}
	r.write(rel, b.String())
}

// entry is one registry entry in YAML.
func entry(command, page, check string, interactive string, destructive bool, extra ...string) string {
	d := "false"
	if destructive {
		d = "true"
	}
	kind := "command"
	subst := "{}"
	for _, e := range extra {
		switch {
		case e == "function":
			kind = "function"
		case strings.HasPrefix(e, "subst:"):
			subst = strings.TrimPrefix(e, "subst:")
		}
	}
	return "  - command: " + quote(command) + "\n    page: " + page + "\n    check: " + check + "\n    kind: " + kind +
		"\n    preconditions: []\n    substitutions: " + subst + "\n    interactive: " + interactive + "\n    destructive: " + d + "\n"
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func (r *repo) registry(entries ...string) {
	r.write("conformance/docs-commands.yaml", "commands:\n"+strings.Join(entries, ""))
}

// labConfig writes a lab configuration and returns its path.
func (r *repo) labConfig() string {
	p := filepath.Join(r.root, "lab", "lab.yaml")
	r.write("lab/lab.yaml", "lab: {name: lab1, dnsZone: lab1.example.org}\naccess: {user: officina}\nservers:\n  - {hostname: node1, address: 192.0.2.11}\n")
	return p
}

// fakeShell records every script and answers with the configured status.
type fakeShell struct {
	scripts []string
	dirs    []string
	fail    map[string]int // substring of a script -> exit status
}

func (f *fakeShell) Run(_ context.Context, dir, script string, _ []string) (docscommands.Output, error) {
	f.scripts = append(f.scripts, script)
	f.dirs = append(f.dirs, dir)
	for s, code := range f.fail {
		if strings.Contains(script, s) {
			return docscommands.Output{ExitCode: code, Stderr: "boom"}, nil
		}
	}
	return docscommands.Output{}, nil
}

func (r *repo) in(shell docscommands.Shell, earlier ...checks.Result) docscommands.Input {
	return docscommands.Input{Root: r.root, Lab: checks.Lab{Name: "lab1", DNSZone: "lab1.example.org", ConfigPath: r.labConfig()},
		Earlier: earlier, Shell: shell}
}

func passed(names ...string) []checks.Result {
	var out []checks.Result
	for _, n := range names {
		out = append(out, checks.Result{Name: n, Verdict: checks.Pass})
	}
	return out
}

func evaluate(t *testing.T, in docscommands.Input) checks.Report {
	t.Helper()
	rep, err := docscommands.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	return rep
}

func requireObservation(t *testing.T, rep checks.Report, want string) {
	t.Helper()
	for _, o := range rep.Observations {
		if strings.Contains(o, want) {
			return
		}
	}
	t.Errorf("observations %v lack %q", rep.Observations, want)
}

func TestEmptyRegistryFails(t *testing.T) {
	r := newRepo(t)
	r.registry()
	rep := evaluate(t, r.in(&fakeShell{}))
	if rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s", rep.Verdict)
	}
	requireObservation(t, rep, "registry is empty")
}

// An entry registered weaker than its classification rule fails the check
// before anything runs.
func TestWeakerRegistrationFailsBeforeAnythingRuns(t *testing.T) {
	r := newRepo(t)
	r.page("docs/guides/reset.md", "mkdir -p work", "officina-bootloader destroy --confirm-lab <lab name> --export-to <path>")
	r.registry(
		entry("mkdir -p work", "docs/guides/reset.md", "conf.docs-commands", "none", false),
		entry("officina-bootloader destroy --confirm-lab <lab name> --export-to <path>", "docs/guides/reset.md", "conf.destroy-guard", "none", false,
			`subst:{"<lab name>": "lab file name", "<path>": "run export directory"}`),
	)
	sh := &fakeShell{}
	rep := evaluate(t, r.in(sh, passed("conf.destroy-guard")...))
	if rep.Verdict != checks.Fail || len(sh.scripts) != 0 {
		t.Fatalf("verdict %s, %d scripts run", rep.Verdict, len(sh.scripts))
	}
	requireObservation(t, rep, "registered as not destructive")
}

// Run entries run in page order, in one temporary working directory per
// page, with placeholders replaced from the lab; a function is defined
// before the first command of a page that calls it, and never run alone.
func TestRunEntriesInPageOrderWithFunctionsAndSubstitutions(t *testing.T) {
	r := newRepo(t)
	fn := "officina-bootloader() {\n  docker run --rm officina \"$@\"\n}"
	r.page("docs/deployment_guide.md", fn, "mkdir -p lab1/config", "cd lab1", "officina-bootloader --help")
	r.page("docs/reference/network.md", "getent hosts argocd.<zone>", "officina-bootloader --help")
	r.registry(
		entry(fn, "docs/deployment_guide.md", "conf.docs-commands", "none", false, "function"),
		entry("mkdir -p lab1/config", "docs/deployment_guide.md", "conf.docs-commands", "none", false),
		entry("cd lab1", "docs/deployment_guide.md", "conf.docs-commands", "none", false),
		entry("officina-bootloader --help", "docs/deployment_guide.md", "conf.docs-commands", "none", false),
		entry("getent hosts argocd.<zone>", "docs/reference/network.md", "conf.docs-commands", "none", false,
			`subst:{"<zone>": "lab configuration lab.dnsZone"}`),
		entry("officina-bootloader --help", "docs/reference/network.md", "conf.docs-commands", "none", false),
	)
	sh := &fakeShell{}
	rep := evaluate(t, r.in(sh))
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if len(sh.scripts) != 5 {
		t.Fatalf("%d scripts, want the five run entries: %q", len(sh.scripts), sh.scripts)
	}
	want := []string{"mkdir -p lab1/config", "cd lab1", "officina-bootloader --help", "getent hosts argocd.lab1.example.org", "officina-bootloader --help"}
	for i, w := range want {
		if !strings.Contains(sh.scripts[i], w) {
			t.Errorf("script %d %q lacks %q", i, sh.scripts[i], w)
		}
	}
	defs := func(s string) int { return strings.Count(s, "officina-bootloader() {") }
	if defs(sh.scripts[0]) != 0 || defs(sh.scripts[1]) != 0 || defs(sh.scripts[2]) != 1 || defs(sh.scripts[4]) != 1 {
		t.Errorf("function definitions per script: %d %d %d %d %d", defs(sh.scripts[0]), defs(sh.scripts[1]), defs(sh.scripts[2]), defs(sh.scripts[3]), defs(sh.scripts[4]))
	}
	if sh.dirs[0] != sh.dirs[1] || sh.dirs[0] == sh.dirs[3] || !strings.HasPrefix(sh.dirs[0], os.TempDir()) && sh.dirs[0] == "" {
		t.Errorf("working directories %v: one per page", sh.dirs)
	}
}

// The commands of a page share their working directory, as in a terminal.
func TestRunEntriesWithBash(t *testing.T) {
	r := newRepo(t)
	r.page("docs/user/using-the-lab.md", "mkdir -p lab1/config", "cd lab1", "test -d config")
	r.registry(
		entry("mkdir -p lab1/config", "docs/user/using-the-lab.md", "conf.docs-commands", "none", false),
		entry("cd lab1", "docs/user/using-the-lab.md", "conf.docs-commands", "none", false),
		entry("test -d config", "docs/user/using-the-lab.md", "conf.docs-commands", "none", false),
	)
	rep := evaluate(t, r.in(docscommands.Bash{}))
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

// A run entry that does not succeed fails the check and is named.
func TestFailingRunEntry(t *testing.T) {
	r := newRepo(t)
	r.page("docs/user/using-the-lab.md", "false")
	r.registry(entry("false", "docs/user/using-the-lab.md", "conf.docs-commands", "none", false))
	rep := evaluate(t, r.in(&fakeShell{fail: map[string]int{"false": 1}}))
	if rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s", rep.Verdict)
	}
	requireObservation(t, rep, "docs/user/using-the-lab.md: false: exit status 1")
}

// Delegated entries pass only when their check passed earlier in the same
// run and that check runs the same command form.
func TestDelegatedEntries(t *testing.T) {
	destroy := "officina-bootloader destroy --confirm-lab <lab name> --export-to <path>"
	login := "officina-bootloader login"
	setup := func(t *testing.T) *repo {
		r := newRepo(t)
		r.page("docs/guides/lab-reset.md", destroy, login)
		r.registry(
			entry(destroy, "docs/guides/lab-reset.md", "conf.destroy-guard", "browser", true,
				`subst:{"<lab name>": "lab file name", "<path>": "run export directory"}`),
			entry(login, "docs/guides/lab-reset.md", "conf.operator-auth", "browser", false),
		)
		return r
	}
	t.Run("both checks passed", func(t *testing.T) {
		sh := &fakeShell{}
		rep := evaluate(t, setup(t).in(sh, ranForms("conf.destroy-guard", destroy), ranForms("conf.operator-auth", login)))
		if rep.Verdict != checks.Pass || len(sh.scripts) != 0 {
			t.Fatalf("verdict %s, scripts %d: %v", rep.Verdict, len(sh.scripts), rep.Observations)
		}
	})
	t.Run("check missing from the run", func(t *testing.T) {
		rep := evaluate(t, setup(t).in(&fakeShell{}, ranForms("conf.operator-auth", login)))
		if rep.Verdict != checks.Fail {
			t.Fatalf("verdict %s", rep.Verdict)
		}
		requireObservation(t, rep, "conf.destroy-guard did not run in this run")
	})
	t.Run("check failed", func(t *testing.T) {
		rep := evaluate(t, setup(t).in(&fakeShell{}, ranForms("conf.operator-auth", login),
			checks.Result{Name: "conf.destroy-guard", Verdict: checks.Fail}))
		requireObservation(t, rep, "conf.destroy-guard did not pass")
	})
	t.Run("command form not run by the check", func(t *testing.T) {
		rep := evaluate(t, setup(t).in(&fakeShell{}, ranForms("conf.destroy-guard", destroy), ranForms("conf.operator-auth")))
		if rep.Verdict != checks.Fail {
			t.Fatalf("verdict %s", rep.Verdict)
		}
		requireObservation(t, rep, "conf.operator-auth did not run this command form in this run")
	})
}

// A command whose nested command is not a run entry is delegated with it.
func TestNestedCommandDelegatesTheOuterCommand(t *testing.T) {
	r := newRepo(t)
	outer := "aws sts assume-role-with-web-identity --web-identity-token \"$(officina-bootloader login --print-token)\""
	nested := "officina-bootloader login --print-token"
	r.page("docs/user/using-the-lab.md", outer)
	r.registry(
		entry(outer, "docs/user/using-the-lab.md", "conf.operator-auth", "browser", false),
		entry(nested, "docs/user/using-the-lab.md", "conf.operator-auth", "browser", false),
	)
	sh := &fakeShell{}
	rep := evaluate(t, r.in(sh, ranForms("conf.operator-auth", outer, nested)))
	if rep.Verdict != checks.Pass || len(sh.scripts) != 0 {
		t.Fatalf("verdict %s, scripts %q: %v", rep.Verdict, sh.scripts, rep.Observations)
	}
	if got := rep.Details["delegated"]; got != 2 {
		t.Errorf("delegated %v, want both entries", got)
	}
}

// Contributor-page entries are confirmed against the offline checks of the
// same run.
func TestContributorEntries(t *testing.T) {
	r := newRepo(t)
	r.page("docs/contributing.md", "make lint")
	r.registry(entry("make lint", "docs/contributing.md", "ci.lint", "none", false))
	if rep := evaluate(t, r.in(&fakeShell{}, passed("ci.lint")...)); rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	rep := evaluate(t, r.in(&fakeShell{}))
	requireObservation(t, rep, "ci.lint did not run in this run")
}

// A placeholder without a value refuses the run entry.
func TestUnknownSubstitution(t *testing.T) {
	r := newRepo(t)
	r.page("docs/user/using-the-lab.md", "echo <alert id>")
	r.registry(entry("echo <alert id>", "docs/user/using-the-lab.md", "conf.docs-commands", "none", false,
		`subst:{"<alert id>": "an open alert"}`))
	rep := evaluate(t, r.in(&fakeShell{}))
	requireObservation(t, rep, "no value for <alert id>")
	in := r.in(&fakeShell{})
	in.Options = map[string]string{"docs.<alert id>": "01ALERT"}
	sh := &fakeShell{}
	in.Shell = sh
	if rep := evaluate(t, in); rep.Verdict != checks.Pass || !slices.ContainsFunc(sh.scripts, func(s string) bool { return strings.Contains(s, "echo 01ALERT") }) {
		t.Errorf("verdict %s, scripts %q", rep.Verdict, sh.scripts)
	}
}

// Without a lab nothing runs.
func TestNeedsALab(t *testing.T) {
	r := newRepo(t)
	r.page("docs/user/using-the-lab.md", "true")
	r.registry(entry("true", "docs/user/using-the-lab.md", "conf.docs-commands", "none", false))
	in := r.in(&fakeShell{})
	in.Lab = checks.Lab{}
	if _, err := docscommands.Evaluate(context.Background(), in); err == nil {
		t.Error("ran without a lab")
	}
}

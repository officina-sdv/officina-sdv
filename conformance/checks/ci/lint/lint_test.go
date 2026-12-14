// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lint_test

// This test exercises the documented contributor command `make lint`.
//officina:docs-command ci.lint make lint

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/lint"
)

// tools maps each lock entry name to the command that prints its version.
var tools = map[string][]string{
	"golangci-lint": {"golangci-lint", "version"},
	"yamllint":      {"yamllint", "--version"},
	"ansible-lint":  {"ansible-lint", "--version"},
	"opentofu":      {"tofu", "version"},
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "Makefile")); err != nil {
		t.Fatalf("repository root not found: %v", err)
	}
	return root
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "conformance", "testdata", "lint", name)
}

var versionRe = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`)

// installedVersion returns the version that a tool on PATH reports.
func installedVersion(t *testing.T, name string) string {
	t.Helper()
	cmd := tools[name]
	if _, err := exec.LookPath(cmd[0]); err != nil {
		t.Skipf("%s not on PATH", cmd[0])
	}
	out, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", cmd[0], err, out)
	}
	v := versionRe.FindString(string(out))
	if v == "" {
		t.Fatalf("%s: no version in %q", cmd[0], out)
	}
	return v
}

// writeLock writes a component lock that pins the linters at the given
// versions; a tool mapped to "" is left out.
func writeLock(t *testing.T, versions map[string]string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("apiVersion: platform.officina-sdv.github.io/v1alpha1\nkind: ComponentLock\ncomponents:\n")
	for _, name := range []string{"golangci-lint", "yamllint", "ansible-lint", "opentofu"} {
		v := versions[name]
		if v == "" {
			continue
		}
		fmt.Fprintf(&b, "  - name: %s\n    kind: binary\n    version: %s\n    source: https://example.invalid/%s\n"+
			"    digest: sha256:%064d\n    licence: Apache-2.0\n    stage: deployer\n", name, v, name, 0)
	}
	p := filepath.Join(t.TempDir(), "components.lock.yaml")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func lockedAsInstalled(t *testing.T) map[string]string {
	t.Helper()
	m := map[string]string{}
	for name := range tools {
		m[name] = installedVersion(t, name)
	}
	return m
}

func run(t *testing.T, lintRoot, lock string) lint.Outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out, err := lint.Run(ctx, lint.Options{RepoRoot: repoRoot(t), LintRoot: lintRoot, Lock: lock})
	if err != nil {
		t.Fatalf("lint.Run: %v", err)
	}
	return out
}

func TestFindingsFixturesFail(t *testing.T) {
	lock := writeLock(t, lockedAsInstalled(t))
	cases := []struct {
		fixture, tool, file string
	}{
		{"go", "golangci-lint", "main.go"},
		{"yaml", "yamllint", "values.yaml"},
		{"ansible", "ansible-lint", "site.yml"},
		{"tofu", "opentofu", "main.tf"},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			out := run(t, fixture(t, c.fixture), lock)
			if out.Passed {
				t.Fatalf("make lint passed on the %s fixture", c.fixture)
			}
			if out.ExitCode == 0 {
				t.Errorf("make lint exited 0 on the %s fixture", c.fixture)
			}
			var failed []string
			for _, r := range out.Tools {
				if !r.Passed {
					failed = append(failed, r.Tool)
				}
			}
			if len(failed) != 1 || failed[0] != c.tool {
				t.Errorf("failing tools: got %v, want exactly [%s]\n%s", failed, c.tool, out.Output)
			}
			if !strings.Contains(out.Output, "FAILED: "+c.tool) {
				t.Errorf("output does not name the failing tool %s\n%s", c.tool, out.Output)
			}
			if !strings.Contains(out.Output, c.file) {
				t.Errorf("output does not name the file %s\n%s", c.file, out.Output)
			}
		})
	}
}

func TestCleanFixturePasses(t *testing.T) {
	out := run(t, fixture(t, "clean"), writeLock(t, lockedAsInstalled(t)))
	if !out.Passed || out.ExitCode != 0 {
		t.Fatalf("make lint failed on the clean fixture (exit %d)\n%s", out.ExitCode, out.Output)
	}
	if len(out.Tools) != len(tools) {
		t.Errorf("tool results: got %d, want %d", len(out.Tools), len(tools))
	}
}

func TestToolMissingFromLockFails(t *testing.T) {
	versions := lockedAsInstalled(t)
	versions["yamllint"] = ""
	out := run(t, fixture(t, "clean"), writeLock(t, versions))
	if out.Passed {
		t.Fatal("make lint passed although yamllint is not in the lock")
	}
	if !strings.Contains(out.Output, "FAILED: yamllint") {
		t.Errorf("output does not name yamllint\n%s", out.Output)
	}
}

func TestToolVersionDiffersFromLockFails(t *testing.T) {
	versions := lockedAsInstalled(t)
	versions["opentofu"] = "0.0.1"
	out := run(t, fixture(t, "clean"), writeLock(t, versions))
	if out.Passed {
		t.Fatal("make lint passed although opentofu differs from the lock")
	}
	if !strings.Contains(out.Output, "FAILED: opentofu") {
		t.Errorf("output does not name opentofu\n%s", out.Output)
	}
}

func TestCheckIsRegistered(t *testing.T) {
	c, ok := checks.Default.Lookup("ci.lint")
	if !ok {
		t.Fatal("ci.lint is not registered")
	}
	if c.Suite != checks.SuiteOffline {
		t.Fatalf("suite: got %s, want offline", c.Suite)
	}
	env := &checks.Env{RepoRoot: repoRoot(t), Options: map[string]string{
		"lint-root": fixture(t, "clean"),
		"lock":      writeLock(t, lockedAsInstalled(t)),
	}}
	r := checks.Execute(context.Background(), c, env)
	if r.Verdict != checks.Pass {
		t.Fatalf("ci.lint on the clean fixture: %s %v", r.Verdict, r.Observations)
	}
	env.Options["lint-root"] = fixture(t, "yaml")
	if r := checks.Execute(context.Background(), c, env); r.Verdict != checks.Fail {
		t.Fatalf("ci.lint on the yaml fixture: got %s, want fail", r.Verdict)
	}
}

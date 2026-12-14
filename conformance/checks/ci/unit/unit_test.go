// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package unit_test

// The Makefile target of this check is the command form documented in
// docs/contributing.md:
//
//officina:docs-command ci.unit make unit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/unit"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// module builds a small module with a core package (half covered), a package
// with a passing and a failing test, and a package that does not build.
func module(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "go.mod", "module example.org/m\n\ngo 1.27\n")
	write(t, root, "bootloader/internal/core/core.go", "package core\n\nfunc A(x int) int {\n\tif x > 0 {\n\t\treturn 1\n\t}\n\treturn 2\n}\n")
	write(t, root, "bootloader/internal/core/core_test.go", "package core\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {\n\tif A(1) != 1 {\n\t\tt.Fatal()\n\t}\n}\n")
	write(t, root, "other/other_test.go", "package other\n\nimport \"testing\"\n\nfunc TestPasses(t *testing.T) {}\n\nfunc TestFails(t *testing.T) { t.Fatal(\"no\") }\n\nfunc helper() {}\n")
	write(t, root, "broken/broken_test.go", "package broken\n\nimport \"testing\"\n\nfunc TestBroken(t *testing.T) { undefinedCall() }\n")
	return root
}

func runCheck(t *testing.T, root string, opts map[string]string) checks.Result {
	t.Helper()
	c, ok := checks.Default.Lookup(unit.Name)
	if !ok {
		t.Fatal("ci.unit not registered")
	}
	return checks.Execute(context.Background(), c, &checks.Env{RepoRoot: root, Options: opts})
}

func results(t *testing.T, r checks.Result) map[string]string {
	t.Helper()
	raw, _ := json.Marshal(r.Details["tests"])
	var tests []struct{ Package, Name, Result string }
	if err := json.Unmarshal(raw, &tests); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, x := range tests {
		out[x.Name] = x.Result
	}
	return out
}

func TestNamedTests(t *testing.T) {
	root := module(t)
	r := runCheck(t, root, map[string]string{"tests": "other/other_test.go\nbroken/broken_test.go"})
	if r.Verdict != checks.Fail {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
	got := results(t, r)
	want := map[string]string{"TestPasses": "pass", "TestFails": "fail", "TestBroken": "build-error"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q (all %v)", k, got[k], v, got)
		}
	}
	if _, ok := got["helper"]; ok {
		t.Error("a non-test function was selected")
	}
}

// A failed run shows the output of each failed test, and every run names the
// tests that were skipped and why.
func TestFailureOutputAndSkipsAreReported(t *testing.T) {
	root := module(t)
	_ = os.RemoveAll(filepath.Join(root, "broken"))
	write(t, root, "other/skip_test.go", "package other\n\nimport \"testing\"\n\nfunc TestNeedsTool(t *testing.T) { t.Skip(\"tool is not installed\") }\n")
	r := runCheck(t, root, nil)
	if r.Verdict != checks.Fail {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
	all := strings.Join(r.Observations, "\n")
	for _, want := range []string{
		"example.org/m/other.TestFails: fail",
		"other_test.go:7: no",
		"example.org/m/other.TestNeedsTool: skipped: skip_test.go:5: tool is not installed",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("observations lack %q:\n%s", want, all)
		}
	}
	if got := results(t, r); got["TestNeedsTool"] != "skip" || got["TestPasses"] != "pass" {
		t.Errorf("results %v", got)
	}

	// A run without failures still names the skipped test.
	_ = os.Remove(filepath.Join(root, "other", "other_test.go"))
	write(t, root, "bootloader/internal/core/more_test.go", "package core\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) {\n\tif A(0) != 2 {\n\t\tt.Fatal()\n\t}\n}\n")
	r = runCheck(t, root, nil)
	if r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
	if all := strings.Join(r.Observations, "\n"); !strings.Contains(all, "TestNeedsTool: skipped: skip_test.go:5: tool is not installed") {
		t.Errorf("a passing run does not name the skipped test:\n%s", all)
	}
}

// A named test that is skipped is reported as skipped, not as passed.
func TestNamedSkippedTest(t *testing.T) {
	root := module(t)
	write(t, root, "other/skip_test.go", "package other\n\nimport \"testing\"\n\nfunc TestNeedsTool(t *testing.T) { t.Skip(\"tool is not installed\") }\n")
	r := runCheck(t, root, map[string]string{"tests": "other/skip_test.go"})
	if got := results(t, r); got["TestNeedsTool"] != "skip" {
		t.Errorf("results %v, want TestNeedsTool skip", got)
	}
	if all := strings.Join(r.Observations, "\n"); !strings.Contains(all, "TestNeedsTool: skipped: skip_test.go:5: tool is not installed") {
		t.Errorf("observations do not name the skipped test:\n%s", all)
	}
}

func TestNamedTestFileMustExist(t *testing.T) {
	root := module(t)
	if r := runCheck(t, root, map[string]string{"tests": "missing/missing_test.go"}); r.Verdict != checks.Error {
		t.Fatalf("verdict %s, want error", r.Verdict)
	}
}

func TestCoverageGate(t *testing.T) {
	root := module(t)
	_ = os.RemoveAll(filepath.Join(root, "broken"))
	_ = os.Remove(filepath.Join(root, "other", "other_test.go"))
	r := runCheck(t, root, nil)
	if r.Verdict != checks.Fail {
		t.Fatalf("verdict %s, want fail below the coverage minimum: %v", r.Verdict, r.Observations)
	}
	cov, _ := r.Details["coverage"].(map[string]any)
	if cov["statements"] != 3 || cov["covered"] != 2 {
		t.Fatalf("coverage: %v", cov)
	}

	// Covering both branches passes.
	write(t, root, "bootloader/internal/core/more_test.go", "package core\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) {\n\tif A(0) != 2 {\n\t\tt.Fatal()\n\t}\n}\n")
	if r := runCheck(t, root, nil); r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
}

func TestCoverageCountsBlocksOnce(t *testing.T) {
	profile := []byte("mode: set\n" +
		"example.org/m/bootloader/internal/a/a.go:3.1,4.2 2 0\n" +
		"example.org/m/bootloader/internal/a/a.go:3.1,4.2 2 1\n" +
		"example.org/m/bootloader/internal/a/a.go:5.1,6.2 1 0\n" +
		"example.org/m/conformance/x/x.go:1.1,2.2 5 1\n")
	stmts, covered := unit.Coverage(profile, "example.org/m", unit.CorePackages)
	if stmts != 3 || covered != 2 {
		t.Fatalf("got %d/%d, want 2/3", covered, stmts)
	}
	if s, _ := unit.Coverage([]byte("mode: set\n"), "example.org/m", unit.CorePackages); s != 0 {
		t.Fatal("empty profile has statements")
	}
}

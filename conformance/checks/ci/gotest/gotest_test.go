// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package gotest_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/gotest"
)

// events is the output of `go test -json` for a package with a passing test,
// a failing test with a failing subtest, a skipped test and a passing test
// with a skipped subtest.
const events = `{"Action":"start","Package":"example.org/m/p"}
{"Action":"run","Package":"example.org/m/p","Test":"TestPasses"}
{"Action":"output","Package":"example.org/m/p","Test":"TestPasses","Output":"=== RUN   TestPasses\n"}
{"Action":"output","Package":"example.org/m/p","Test":"TestPasses","Output":"    p_test.go:5: noise of a passing test\n"}
{"Action":"output","Package":"example.org/m/p","Test":"TestPasses","Output":"--- PASS: TestPasses (0.00s)\n"}
{"Action":"pass","Package":"example.org/m/p","Test":"TestPasses"}
{"Action":"run","Package":"example.org/m/p","Test":"TestFails"}
{"Action":"output","Package":"example.org/m/p","Test":"TestFails","Output":"=== RUN   TestFails\n"}
{"Action":"output","Package":"example.org/m/p","Test":"TestFails","Output":"    p_test.go:9: before the case\n"}
{"Action":"run","Package":"example.org/m/p","Test":"TestFails/case"}
{"Action":"output","Package":"example.org/m/p","Test":"TestFails/case","Output":"=== RUN   TestFails/case\n"}
{"Action":"output","Package":"example.org/m/p","Test":"TestFails/case","Output":"    p_test.go:11: tool is not on PATH\n"}
{"Action":"output","Package":"example.org/m/p","Test":"TestFails/case","Output":"--- FAIL: TestFails/case (0.00s)\n"}
{"Action":"fail","Package":"example.org/m/p","Test":"TestFails/case"}
{"Action":"output","Package":"example.org/m/p","Test":"TestFails","Output":"--- FAIL: TestFails (0.00s)\n"}
{"Action":"fail","Package":"example.org/m/p","Test":"TestFails"}
{"Action":"run","Package":"example.org/m/p","Test":"TestSkips"}
{"Action":"output","Package":"example.org/m/p","Test":"TestSkips","Output":"=== RUN   TestSkips\n"}
{"Action":"output","Package":"example.org/m/p","Test":"TestSkips","Output":"    p_test.go:15: git is not installed\n"}
{"Action":"output","Package":"example.org/m/p","Test":"TestSkips","Output":"--- SKIP: TestSkips (0.00s)\n"}
{"Action":"skip","Package":"example.org/m/p","Test":"TestSkips"}
{"Action":"run","Package":"example.org/m/p","Test":"TestCases"}
{"Action":"output","Package":"example.org/m/p","Test":"TestCases","Output":"=== RUN   TestCases\n"}
{"Action":"run","Package":"example.org/m/p","Test":"TestCases/as_root"}
{"Action":"output","Package":"example.org/m/p","Test":"TestCases/as_root","Output":"=== RUN   TestCases/as_root\n"}
{"Action":"output","Package":"example.org/m/p","Test":"TestCases/as_root","Output":"    p_test.go:21: root reads every file\n"}
{"Action":"output","Package":"example.org/m/p","Test":"TestCases/as_root","Output":"--- SKIP: TestCases/as_root (0.00s)\n"}
{"Action":"skip","Package":"example.org/m/p","Test":"TestCases/as_root"}
{"Action":"output","Package":"example.org/m/p","Test":"TestCases","Output":"--- PASS: TestCases (0.00s)\n"}
{"Action":"pass","Package":"example.org/m/p","Test":"TestCases"}
{"Action":"output","Package":"example.org/m/p","Output":"FAIL\n"}
{"Action":"fail","Package":"example.org/m/p"}
`

func TestParseKeepsSkipsApartFromPasses(t *testing.T) {
	r := gotest.Parse([]byte(events))
	got := map[string]string{}
	for _, x := range r.Tests {
		got[x.Name] = x.Result
	}
	want := map[string]string{"TestPasses": gotest.Pass, "TestFails": gotest.Fail, "TestSkips": gotest.Skip, "TestCases": gotest.Pass}
	for name, result := range want {
		if got[name] != result {
			t.Errorf("%s: result %q, want %q", name, got[name], result)
		}
	}
	if len(got) != len(want) {
		t.Errorf("tests %v, want the four top-level tests", got)
	}
	// A skipped test is not a failure.
	if failed := r.Failed(); !slices.Equal(failed, []string{"example.org/m/p.TestFails: fail"}) {
		t.Errorf("failed %v", failed)
	}
	// Every skip is listed with its reason, subtests too.
	wantSkips := []gotest.Skipped{
		{Package: "example.org/m/p", Name: "TestCases/as_root", Reason: "p_test.go:21: root reads every file"},
		{Package: "example.org/m/p", Name: "TestSkips", Reason: "p_test.go:15: git is not installed"},
	}
	if !slices.Equal(r.Skips, wantSkips) {
		t.Errorf("skips %v, want %v", r.Skips, wantSkips)
	}
}

func TestParseKeepsTheOutputOfFailedTests(t *testing.T) {
	r := gotest.Parse([]byte(events))
	out := r.Output("example.org/m/p", "TestFails")
	for _, want := range []string{"before the case", "tool is not on PATH", "--- FAIL: TestFails/case"} {
		if !strings.Contains(out, want) {
			t.Errorf("output of the failed test lacks %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "before the case") > strings.Index(out, "tool is not on PATH") {
		t.Errorf("output of the failed test is out of order:\n%s", out)
	}
	if got := r.Output("example.org/m/p", "TestPasses"); got != "" {
		t.Errorf("output of a passing test kept: %q", got)
	}
}

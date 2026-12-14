// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package gotest runs `go test -json` and summarises its events for the
// offline checks that are built on Go tests.
package gotest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

// Results of one test.
const (
	Pass       = "pass"
	Fail       = "fail"
	Skip       = "skip"
	BuildError = "build-error"
	NotRun     = "not-run"
)

// maxOutput is the most output kept for one failed test, in bytes.
const maxOutput = 16 << 10

// TestResult is the result of one top-level test.
type TestResult struct {
	Package string `json:"package"`
	Name    string `json:"name"`
	Result  string `json:"result"`
}

// Skipped is one skipped test or subtest and the reason it gave.
type Skipped struct {
	Package string `json:"package"`
	Name    string `json:"name"`
	Reason  string `json:"reason"`
}

// Run is the outcome of one `go test -json` invocation.
type Run struct {
	Tests []TestResult
	// Skips are the skipped tests and subtests, by package and name.
	Skips []Skipped
	// output is the output of each failed top-level test, subtests included.
	output map[[2]string]string
	// Packages maps each package to pass, fail or build-error.
	Packages map[string]string
	// ExitOK is true when go test exited with status 0.
	ExitOK bool
	// Tail is the last part of the non-JSON output (build errors).
	Tail string
}

type event struct {
	Action      string `json:"Action"`
	Package     string `json:"Package"`
	ImportPath  string `json:"ImportPath"`
	Test        string `json:"Test"`
	Output      string `json:"Output"`
	FailedBuild string `json:"FailedBuild"`
}

// Go runs `go test -json <args>` in dir.
func Go(ctx context.Context, dir string, args ...string) (*Run, error) {
	cmd := exec.CommandContext(ctx, "go", append([]string{"test", "-json"}, args...)...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	if err != nil && !asExit(err, &exitErr) {
		return nil, err
	}
	r := Parse(stdout.Bytes())
	r.ExitOK = err == nil
	tail := stderr.String()
	if len(tail) > 4000 {
		tail = tail[len(tail)-4000:]
	}
	r.Tail = strings.TrimSpace(r.Tail + "\n" + tail)
	return r, nil
}

func asExit(err error, target **exec.ExitError) bool {
	e, ok := err.(*exec.ExitError) //nolint:errorlint // exec returns the type directly
	if ok {
		*target = e
	}
	return ok
}

// Parse summarises the JSON events of go test.
func Parse(out []byte) *Run {
	r := &Run{Packages: map[string]string{}, output: map[[2]string]string{}}
	tests := map[[2]string]string{}
	// own is the output of each running test or subtest (the reason of a
	// skip); whole is the output of each running top-level test with its
	// subtests (the output of a failure). Both are dropped when the test ends.
	own := map[[2]string]*strings.Builder{}
	whole := map[[2]string]*strings.Builder{}
	output := map[string]*strings.Builder{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	var tail strings.Builder
	for sc.Scan() {
		line := sc.Bytes()
		var e event
		if json.Unmarshal(line, &e) != nil {
			tail.Write(line)
			tail.WriteByte('\n')
			continue
		}
		pkg := e.Package
		if pkg == "" {
			pkg = e.ImportPath
		}
		if e.Action == "build-output" || e.Action == "build-fail" {
			if output[pkg] == nil {
				output[pkg] = &strings.Builder{}
			}
			output[pkg].WriteString(e.Output)
			continue
		}
		if e.Test == "" {
			if e.Action == "output" {
				if output[pkg] == nil {
					output[pkg] = &strings.Builder{}
				}
				output[pkg].WriteString(e.Output)
			}
			switch e.Action {
			case "pass", "skip":
				r.Packages[pkg] = Pass
			case "fail":
				out := ""
				if output[pkg] != nil {
					out = output[pkg].String()
				}
				if e.FailedBuild != "" || strings.Contains(out, "[build failed]") || strings.Contains(out, "[setup failed]") {
					r.Packages[pkg] = BuildError
				} else {
					r.Packages[pkg] = Fail
				}
			}
			continue
		}
		key := [2]string{pkg, e.Test}
		top, _, sub := strings.Cut(e.Test, "/")
		topKey := [2]string{pkg, top}
		switch e.Action {
		case "output":
			if own[key] == nil {
				own[key] = &strings.Builder{}
			}
			own[key].WriteString(e.Output)
			if whole[topKey] == nil {
				whole[topKey] = &strings.Builder{}
			}
			whole[topKey].WriteString(e.Output)
			continue
		case "skip":
			reason := ""
			if own[key] != nil {
				reason = skipReason(own[key].String())
			}
			r.Skips = append(r.Skips, Skipped{Package: pkg, Name: e.Test, Reason: reason})
		}
		if e.Action == "pass" || e.Action == "skip" || e.Action == "fail" {
			delete(own, key)
		}
		if sub {
			continue
		}
		switch e.Action {
		case "pass":
			tests[key] = Pass
		case "skip":
			tests[key] = Skip
		case "fail":
			tests[key] = Fail
			if whole[key] != nil {
				s := whole[key].String()
				if len(s) > maxOutput {
					s = s[len(s)-maxOutput:]
				}
				r.output[key] = s
			}
		}
		if e.Action == "pass" || e.Action == "skip" || e.Action == "fail" {
			delete(whole, key)
		}
	}
	sort.Slice(r.Skips, func(i, j int) bool {
		if r.Skips[i].Package != r.Skips[j].Package {
			return r.Skips[i].Package < r.Skips[j].Package
		}
		return r.Skips[i].Name < r.Skips[j].Name
	})
	for pkg, b := range output {
		if r.Packages[pkg] == BuildError {
			s := b.String()
			if len(s) > 2000 {
				s = s[len(s)-2000:]
			}
			tail.WriteString(s)
		}
	}
	for k, v := range tests {
		r.Tests = append(r.Tests, TestResult{Package: k[0], Name: k[1], Result: v})
	}
	sort.Slice(r.Tests, func(i, j int) bool {
		if r.Tests[i].Package != r.Tests[j].Package {
			return r.Tests[i].Package < r.Tests[j].Package
		}
		return r.Tests[i].Name < r.Tests[j].Name
	})
	r.Tail = tail.String()
	return r
}

// skipReason is the text a skipped test printed, without the lines of the
// test framework.
func skipReason(output string) string {
	var lines []string
	for _, l := range strings.Split(output, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "=== ") || strings.HasPrefix(l, "--- ") {
			continue
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "; ")
}

// Output returns the output of a failed top-level test, subtests included,
// and "" for any other test.
func (r *Run) Output(pkg, test string) string {
	return r.output[[2]string{pkg, test}]
}

// SkipLines returns one line for each skipped test, with its reason.
func (r *Run) SkipLines() []string {
	out := make([]string, 0, len(r.Skips))
	for _, s := range r.Skips {
		reason := s.Reason
		if reason == "" {
			reason = "no reason given"
		}
		out = append(out, s.Package+"."+s.Name+": skipped: "+reason)
	}
	return out
}

// Failed returns the tests and packages that did not pass. A skipped test
// is not a failure; SkipLines names it.
func (r *Run) Failed() []string {
	return r.FailedWithOutput(0)
}

// FailedWithOutput returns Failed with the last n lines of the output of
// each failed test after its line.
func (r *Run) FailedWithOutput(n int) []string {
	var out []string
	for _, t := range r.Tests {
		if t.Result == Pass || t.Result == Skip {
			continue
		}
		out = append(out, t.Package+"."+t.Name+": "+t.Result)
		if o := strings.TrimRight(r.Output(t.Package, t.Name), "\n"); n > 0 && o != "" {
			lines := strings.Split(o, "\n")
			if len(lines) > n {
				lines = append([]string{fmt.Sprintf("    ... (%d earlier lines)", len(lines)-n)}, lines[len(lines)-n:]...)
			}
			out = append(out, strings.Join(lines, "\n"))
		}
	}
	pkgs := make([]string, 0, len(r.Packages))
	for p, v := range r.Packages {
		if v == BuildError {
			pkgs = append(pkgs, p+": "+v)
		}
	}
	sort.Strings(pkgs)
	return append(out, pkgs...)
}

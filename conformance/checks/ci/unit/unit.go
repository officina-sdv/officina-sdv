// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package unit is the offline check ci.unit: the Go unit tests, with a line
// coverage gate for the core services. With named test files (red runs) it
// runs only the Test functions of those files.
package unit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/gotest"
)

// Name is the public name of the check.
const Name = "ci.unit"

// CorePackages are the packages of the core services, under the coverage gate.
var CorePackages = []string{"bootloader/internal", "bootloader/cmd/officina-bootloader", "cmd/officina-handshake"}

// MinCoverage is the minimum line coverage of the core services, in percent.
const MinCoverage = 80.0

// failureLines is the number of last output lines shown for a failed test.
const failureLines = 40

func init() {
	checks.Register(checks.Check{Name: Name, Suite: checks.SuiteOffline, Run: run})
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	if env.RepoRoot == "" {
		return checks.Report{}, errors.New("no repository root")
	}
	if files := env.Option("tests"); files != "" {
		return runNamed(ctx, env.RepoRoot, strings.Split(files, "\n"))
	}
	return runAll(ctx, env.RepoRoot)
}

func modulePath(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod")) //nolint:gosec // inside the checkout
	if err != nil {
		return "", err
	}
	p := modfile.ModulePath(data)
	if p == "" {
		return "", errors.New("go.mod has no module path")
	}
	return p, nil
}

func runAll(ctx context.Context, root string) (checks.Report, error) {
	mod, err := modulePath(root)
	if err != nil {
		return checks.Report{}, err
	}
	profile, err := os.CreateTemp("", "officina-coverage-*.out")
	if err != nil {
		return checks.Report{}, err
	}
	_ = profile.Close()
	defer func() { _ = os.Remove(profile.Name()) }()
	var coverpkg []string
	for _, p := range CorePackages {
		coverpkg = append(coverpkg, mod+"/"+p+"/...")
	}
	res, err := gotest.Go(ctx, root, "-count=1", "-coverprofile="+profile.Name(), "-coverpkg="+strings.Join(coverpkg, ","), "./...")
	if err != nil {
		return checks.Report{}, err
	}
	data, _ := os.ReadFile(profile.Name())
	stmts, covered := Coverage(data, mod, CorePackages)
	pct := 100.0
	if stmts > 0 {
		pct = 100 * float64(covered) / float64(stmts)
	}
	rep := checks.Report{Verdict: checks.Pass, Details: map[string]any{
		"tests":    res.Tests,
		"coverage": map[string]any{"percent": round1(pct), "statements": stmts, "covered": covered, "minimum": MinCoverage},
	}}
	if !res.ExitOK {
		rep.Verdict = checks.Fail
		rep.Observations = append(rep.Observations, res.FailedWithOutput(failureLines)...)
		if len(res.Failed()) == 0 && res.Tail != "" {
			rep.Observations = append(rep.Observations, lastLines(res.Tail, 20))
		}
	}
	// A skipped test did not run: name it and its reason in every run.
	if len(res.Skips) > 0 {
		rep.Details["skipped"] = res.Skips
		rep.Observations = append(rep.Observations, res.SkipLines()...)
	}
	if pct < MinCoverage {
		rep.Verdict = checks.Fail
		rep.Observations = append(rep.Observations, fmt.Sprintf("core services line coverage %.1f%% is below %.0f%%", pct, MinCoverage))
	}
	return rep, nil
}

func round1(f float64) float64 {
	v, _ := strconv.ParseFloat(strconv.FormatFloat(f, 'f', 1, 64), 64)
	return v
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// Coverage counts the statements and covered statements of a coverage
// profile in the given package directories of the module. Blocks reported by
// several test binaries are counted once, as covered if any covered them.
func Coverage(profile []byte, module string, dirs []string) (stmts, covered int) {
	type block struct {
		n       int
		covered bool
	}
	blocks := map[string]*block{}
	sc := bufio.NewScanner(bytes.NewReader(profile))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "mode:") || line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		file, _, _ := strings.Cut(f[0], ":")
		rel, ok := strings.CutPrefix(file, module+"/")
		if !ok || !inDirs(rel, dirs) {
			continue
		}
		n, err1 := strconv.Atoi(f[1])
		c, err2 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil {
			continue
		}
		b := blocks[f[0]]
		if b == nil {
			b = &block{n: n}
			blocks[f[0]] = b
		}
		b.covered = b.covered || c > 0
	}
	for _, b := range blocks {
		stmts += b.n
		if b.covered {
			covered += b.n
		}
	}
	return stmts, covered
}

func inDirs(rel string, dirs []string) bool {
	for _, d := range dirs {
		if strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	return false
}

var testName = regexp.MustCompile(`^Test([^a-z].*)?$`)

// TestFuncs parses a _test.go file without building it and returns its
// top-level Test functions.
func TestFuncs(path string) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || !testName.MatchString(fn.Name.Name) || fn.Type.Params.NumFields() != 1 {
			continue
		}
		out = append(out, fn.Name.Name)
	}
	return out, nil
}

// runNamed runs only the Test functions of the named files. The check passes
// only if every named test passes; a red run expects every one to fail or to
// fail to build.
func runNamed(ctx context.Context, root string, files []string) (checks.Report, error) {
	mod, err := modulePath(root)
	if err != nil {
		return checks.Report{}, err
	}
	byDir := map[string][]string{}
	for _, f := range files {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.HasSuffix(f, "_test.go") {
			return checks.Report{}, fmt.Errorf("%s is not a _test.go file", f)
		}
		abs := f
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(root, f)
		}
		rel, err := filepath.Rel(root, filepath.Dir(abs))
		if err != nil || strings.HasPrefix(rel, "..") {
			return checks.Report{}, fmt.Errorf("%s is outside the repository", f)
		}
		names, err := TestFuncs(abs)
		if err != nil {
			return checks.Report{}, fmt.Errorf("parse %s: %w", f, err)
		}
		if len(names) == 0 {
			return checks.Report{}, fmt.Errorf("%s has no Test functions", f)
		}
		byDir[filepath.ToSlash(rel)] = append(byDir[filepath.ToSlash(rel)], names...)
	}
	if len(byDir) == 0 {
		return checks.Report{}, errors.New("no test file named")
	}
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	var tests []gotest.TestResult
	allPass := true
	var obs []string
	for _, dir := range dirs {
		names := byDir[dir]
		pkg := mod
		if dir != "." {
			pkg = mod + "/" + dir
		}
		res, err := gotest.Go(ctx, root, "-count=1", "-run", "^("+strings.Join(names, "|")+")$", "./"+dir)
		if err != nil {
			return checks.Report{}, err
		}
		got := map[string]string{}
		for _, t := range res.Tests {
			got[t.Name] = t.Result
		}
		build := false
		for p, v := range res.Packages {
			if v == gotest.BuildError && (p == pkg || strings.HasPrefix(p, pkg+"_test") || strings.HasPrefix(p, pkg+" ")) {
				build = true
			}
		}
		for _, n := range names {
			r := got[n]
			switch {
			case build:
				r = gotest.BuildError
			case r == "":
				r = gotest.NotRun
			}
			// A skipped test did not fail; its result and the observations say
			// that it did not run.
			if r != gotest.Pass && r != gotest.Skip {
				allPass = false
			}
			tests = append(tests, gotest.TestResult{Package: pkg, Name: n, Result: r})
		}
		if build {
			obs = append(obs, pkg+": build failed")
		}
		obs = append(obs, res.SkipLines()...)
	}
	v := checks.Pass
	if !allPass {
		v = checks.Fail
	}
	return checks.Report{Verdict: v, Details: map[string]any{"tests": tests}, Observations: obs}, nil
}

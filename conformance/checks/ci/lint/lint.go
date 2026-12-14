// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package lint implements the offline check ci.lint: it runs `make lint`
// (golangci-lint, yamllint, ansible-lint and tofu validate, each at the version
// of the component lock) and reports each tool's result.
package lint

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Options selects what `make lint` checks.
type Options struct {
	// RepoRoot is the repository whose Makefile runs.
	RepoRoot string
	// LintRoot is the tree to lint (LINT_ROOT); the repository root when empty.
	LintRoot string
	// Lock is the component lock that pins the tools; the repository's when empty.
	Lock string
}

// ToolResult is the result of one linter.
type ToolResult struct {
	Tool   string
	Passed bool
}

// Outcome is the result of one `make lint` run.
type Outcome struct {
	Passed   bool
	ExitCode int
	Tools    []ToolResult
	Output   string
}

const (
	okPrefix     = "lint: ok: "
	failedPrefix = "lint: FAILED: "
)

// Run runs `make lint`, exactly the documented command, with LINT_ROOT and
// LOCK set when the options name them.
func Run(ctx context.Context, o Options) (Outcome, error) {
	if o.RepoRoot == "" {
		return Outcome{}, errors.New("no repository root")
	}
	args := []string{"-C", o.RepoRoot, "--no-print-directory", "lint"}
	for name, p := range map[string]string{"LINT_ROOT": o.LintRoot, "LOCK": o.Lock} {
		if p == "" {
			continue
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return Outcome{}, err
		}
		args = append(args, name+"="+abs)
	}
	cmd := exec.CommandContext(ctx, "make", args...)
	out, err := cmd.CombinedOutput()
	res := Outcome{Output: string(out)}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.ExitCode = exitErr.ExitCode()
	default:
		return res, fmt.Errorf("make lint: %w", err)
	}
	sc := bufio.NewScanner(strings.NewReader(res.Output))
	failed := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if tool, ok := strings.CutPrefix(line, okPrefix); ok {
			res.Tools = append(res.Tools, ToolResult{Tool: tool, Passed: true})
		} else if tool, ok := strings.CutPrefix(line, failedPrefix); ok {
			res.Tools = append(res.Tools, ToolResult{Tool: tool})
			failed = true
		}
	}
	if len(res.Tools) == 0 {
		return res, fmt.Errorf("make lint reported no tool result (exit %d)", res.ExitCode)
	}
	res.Passed = res.ExitCode == 0 && !failed
	return res, nil
}

// maxObservationLines bounds the output kept in a check result.
const maxObservationLines = 40

func runCheck(ctx context.Context, env *checks.Env) (checks.Report, error) {
	out, err := Run(ctx, Options{RepoRoot: env.RepoRoot, LintRoot: env.Option("lint-root"), Lock: env.Option("lock")})
	if err != nil {
		return checks.Report{}, err
	}
	tools := make([]map[string]any, 0, len(out.Tools))
	for _, t := range out.Tools {
		tools = append(tools, map[string]any{"tool": t.Tool, "passed": t.Passed})
	}
	rep := checks.Report{Verdict: checks.Pass, Details: map[string]any{"tools": tools, "exitCode": out.ExitCode}}
	if !out.Passed {
		rep.Verdict = checks.Fail
		lines := strings.Split(strings.TrimRight(out.Output, "\n"), "\n")
		if len(lines) > maxObservationLines {
			lines = lines[len(lines)-maxObservationLines:]
		}
		rep.Observations = lines
	}
	return rep, nil
}

func init() {
	checks.Register(checks.Check{Name: "ci.lint", Suite: checks.SuiteOffline, Run: runCheck})
}

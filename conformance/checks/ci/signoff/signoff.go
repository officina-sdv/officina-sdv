// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package signoff implements ci.signoff: every commit of a range carries a
// Signed-off-by line that matches its author.
package signoff

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// CheckName is the public name of this check.
const CheckName = "ci.signoff"

// Problem is a commit without a matching sign-off.
type Problem struct {
	Commit string
	Author string
	Reason string
}

func (p Problem) String() string {
	return fmt.Sprintf("%s (%s): %s", p.Commit, p.Author, p.Reason)
}

const trailer = "Signed-off-by:"

// Verify checks every commit of rng, merge commits included, in the
// repository at dir.
func Verify(ctx context.Context, dir, rng string) ([]Problem, error) {
	if rng == "" {
		return nil, errors.New("no commit range given")
	}
	cmd := exec.CommandContext(ctx, "git", "log", "--format=%H%x00%an <%ae>%x00%B%x1e", rng)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git log %s: %w: %s", rng, err, strings.TrimSpace(stderr.String()))
	}
	var problems []Problem
	for _, rec := range strings.Split(string(out), "\x1e") {
		parts := strings.SplitN(strings.TrimLeft(rec, "\n"), "\x00", 3)
		if len(parts) != 3 {
			continue
		}
		sha, author, body := parts[0], parts[1], parts[2]
		var signers []string
		for _, line := range strings.Split(body, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), trailer); ok {
				signers = append(signers, strings.TrimSpace(v))
			}
		}
		switch {
		case len(signers) == 0:
			problems = append(problems, Problem{Commit: sha, Author: author, Reason: "no " + trailer + " line"})
		case !contains(signers, author):
			problems = append(problems, Problem{Commit: sha, Author: author,
				Reason: trailer + " does not match the author: " + strings.Join(signers, ", ")})
		}
	}
	return problems, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	rng := env.Option("range")
	if rng == "" {
		rng = "HEAD^!"
	}
	problems, err := Verify(ctx, env.RepoRoot, rng)
	if err != nil {
		return checks.Report{}, err
	}
	obs := make([]string, 0, len(problems))
	commits := make([]string, 0, len(problems))
	for _, p := range problems {
		obs = append(obs, p.String())
		commits = append(commits, p.Commit)
	}
	v := checks.Pass
	if len(problems) > 0 {
		v = checks.Fail
	}
	return checks.Report{
		Verdict:      v,
		Details:      map[string]any{"range": rng, "unsignedCommits": commits},
		Observations: obs,
	}, nil
}

func init() {
	checks.Register(checks.Check{Name: CheckName, Suite: checks.SuiteOffline, Run: run})
}

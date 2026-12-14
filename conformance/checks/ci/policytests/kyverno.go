// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package policytests

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"
)

// wants reads the expected results of every test spec under dir.
func wants(dir string) ([]Result, error) {
	var out []Result
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "kyverno-test.yaml" {
			return err
		}
		data, err := os.ReadFile(p) //nolint:gosec // copied spec
		if err != nil {
			return err
		}
		var s struct {
			Results []struct {
				Policy    string   `yaml:"policy"`
				Kind      string   `yaml:"kind"`
				Resources []string `yaml:"resources"`
				Result    string   `yaml:"result"`
			} `yaml:"results"`
		}
		if err := yamlv3.Unmarshal(data, &s); err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, filepath.Dir(p))
		for _, r := range s.Results {
			for _, res := range r.Resources {
				out = append(out, Result{Spec: filepath.ToSlash(rel), Policy: r.Policy, Kind: r.Kind, Resource: res, Want: r.Result})
			}
		}
		return nil
	})
	return out, err
}

// runKyverno runs the Kyverno CLI on every spec and returns each expected
// result with what Kyverno reported.
func runKyverno(ctx context.Context, o Options, kyverno, dir string) ([]Result, []byte, error) {
	results, err := wants(dir)
	if err != nil {
		return nil, nil, err
	}
	cmd := o.command(ctx, kyverno, "test", dir, "--detailed-results", "--remove-color")
	// A failing expectation makes the CLI exit non-zero; the table says which.
	raw, _ := cmd.CombinedOutput()
	rows := parseTable(string(raw), dir)
	if len(rows) == 0 {
		return results, raw, fmt.Errorf("the Kyverno CLI reported no result: %s", lastLines(string(raw), 5))
	}
	assign(results, rows)
	return results, raw, nil
}

// row is one line of the CLI's result table: whether the expectation held,
// and why.
type row struct {
	spec, policy, resource, result, reason string
	used                                   bool
}

var loadingTest = regexp.MustCompile(`^Loading test\s+\(\s*(.+?)\s*\)`)

// parseTable reads the result tables of `kyverno test --detailed-results`.
func parseTable(out, dir string) []*row {
	var rows []*row
	spec := ""
	for _, line := range strings.Split(out, "\n") {
		if m := loadingTest.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			rel, err := filepath.Rel(dir, filepath.Dir(m[1]))
			if err == nil {
				spec = filepath.ToSlash(rel)
			}
			continue
		}
		cols := strings.Split(line, "│")
		if len(cols) < 8 {
			continue
		}
		id := strings.TrimSpace(cols[1])
		if id == "" || id[0] < '0' || id[0] > '9' {
			continue
		}
		rows = append(rows, &row{
			spec: spec, policy: strings.TrimSpace(cols[2]), resource: strings.TrimSpace(cols[4]),
			result: strings.TrimSpace(cols[5]), reason: strings.TrimSpace(cols[6]),
		})
	}
	return rows
}

// assign sets Got of every expected result from its table row. A row names
// apiVersion/Kind/namespace/name; rows of generating policies name the
// generated resource and are taken in order. An expectation that held gives
// its own value; a "skip" for which the policy produced no result at all
// ("Not found": the policy does not apply) is a skip too.
func assign(results []Result, rows []*row) {
	match := func(r Result, w *row) bool {
		ns, name, ok := strings.Cut(r.Resource, "/")
		if !ok {
			ns, name = "", r.Resource
		}
		return strings.HasSuffix(w.resource, "/"+r.Kind+"/"+ns+"/"+name)
	}
	pick := func(r Result, exact bool) *row {
		for _, w := range rows {
			if w.used || w.spec != r.Spec || w.policy != r.Policy {
				continue
			}
			if !exact || match(r, w) {
				w.used = true
				return w
			}
		}
		return nil
	}
	for i := range results {
		results[i].Got = outcome(results[i], pick(results[i], true))
	}
	for i := range results {
		if results[i].Got == "missing" {
			results[i].Got = outcome(results[i], pick(results[i], false))
		}
	}
}

func outcome(r Result, w *row) string {
	switch {
	case w == nil:
		return "missing"
	case w.result == "Pass":
		return r.Want
	case r.Want == "skip" && w.reason == "Not found":
		return "skip"
	default:
		return "not " + r.Want + " (" + w.reason + ")"
	}
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

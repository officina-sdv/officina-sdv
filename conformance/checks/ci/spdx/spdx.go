// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package spdx implements the offline check ci.spdx: every tracked file carries
// the Apache-2.0 licence identifier and the project copyright line, as a
// comment, as a top-level "$comment" in a JSON schema, or through an
// annotation in REUSE.toml. Upstream files committed unchanged (the locked
// chart dependency archives) carry their upstream licence and copyright
// through an override annotation instead.
package spdx

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Header is the licence header every file carries, in the comment syntax of
// its format.
//
//go:embed header.txt
var Header string

const (
	licenceTag = "SPDX-License-Identifier: Apache-2.0"
	licenceID  = "Apache-2.0"
	copyright  = "The Officina SDV Authors"
	// headerWindow is how much of the start of a file is searched for the header.
	headerWindow = 4096
)

// exempt names the only file that needs no header, by its path.
var exempt = map[string]bool{"LICENSE": true}

// Options selects the files to check.
type Options struct {
	// IncludeUntracked also checks untracked files that Git does not ignore.
	IncludeUntracked bool
}

// Finding is one file without the licence header.
type Finding struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Scan checks the files of the repository at root.
func Scan(root string, opts Options) ([]Finding, error) {
	files, err := gitFiles(root, "ls-files", "-z")
	if err != nil {
		return nil, err
	}
	if opts.IncludeUntracked {
		more, err := gitFiles(root, "ls-files", "-z", "--others", "--exclude-standard")
		if err != nil {
			return nil, err
		}
		files = append(files, more...)
	}
	annotations, err := readAnnotations(filepath.Join(root, "REUSE.toml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var findings []Finding
	seen := map[string]bool{}
	for _, rel := range files {
		if seen[rel] || exempt[rel] {
			continue
		}
		seen[rel] = true
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if errors.Is(err, os.ErrNotExist) {
			continue // deleted in the working tree
		}
		if err != nil {
			return nil, err
		}
		if covered(annotations, rel) {
			continue
		}
		if reason := checkContent(rel, data); reason != "" {
			findings = append(findings, Finding{Path: rel, Reason: reason})
		}
	}
	return findings, nil
}

func checkContent(rel string, data []byte) string {
	if strings.HasSuffix(rel, ".json") {
		var doc map[string]any
		if json.Unmarshal(data, &doc) == nil {
			if c, _ := doc["$comment"].(string); strings.Contains(c, licenceTag) && strings.Contains(c, copyright) {
				return ""
			}
		}
		return `no top-level "$comment" with the licence and copyright, and no REUSE.toml annotation`
	}
	head := data
	if len(head) > headerWindow {
		head = head[:headerWindow]
	}
	hasLicence := bytes.Contains(head, []byte(licenceTag))
	hasCopyright := bytes.Contains(head, []byte(copyright))
	switch {
	case hasLicence && hasCopyright:
		return ""
	case !hasLicence && !hasCopyright:
		return "no licence header and no REUSE.toml annotation"
	case !hasLicence:
		return "no " + licenceTag + " line"
	default:
		return `no copyright line naming "` + copyright + `"`
	}
}

func gitFiles(root string, args ...string) ([]string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	var files []string
	for _, f := range strings.Split(string(out), "\x00") {
		if f != "" {
			files = append(files, f)
		}
	}
	return files, nil
}

type annotation struct {
	paths []*regexp.Regexp
	// only, when set, limits the annotation to these locations.
	only []*regexp.Regexp
}

// stringList accepts a TOML string or an array of strings.
type stringList []string

func (l *stringList) UnmarshalTOML(v any) error {
	switch x := v.(type) {
	case string:
		*l = []string{x}
	case []any:
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return fmt.Errorf("expected a string, got %T", e)
			}
			*l = append(*l, s)
		}
	default:
		return fmt.Errorf("expected a string or an array of strings, got %T", v)
	}
	return nil
}

type reuseFile struct {
	Version     int `toml:"version"`
	Annotations []struct {
		Path       stringList `toml:"path"`
		Precedence string     `toml:"precedence"`
		Copyright  stringList `toml:"SPDX-FileCopyrightText"`
		Licence    string     `toml:"SPDX-License-Identifier"`
	} `toml:"annotations"`
}

// readAnnotations returns the annotations of REUSE.toml that give a path the
// project licence and copyright, or, for committed upstream files, their
// upstream licence and copyright. A missing file has none.
func readAnnotations(path string) ([]annotation, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f reuseFile
	if _, err := toml.Decode(string(data), &f); err != nil {
		return nil, fmt.Errorf("REUSE.toml: %w", err)
	}
	var out []annotation
	for _, a := range f.Annotations {
		var an annotation
		switch {
		case a.Licence == licenceID && hasCopyright(a.Copyright):
		case upstream(a.Precedence, a.Licence, a.Copyright):
			// Upstream content keeps its own licence and copyright, and
			// only in the locations of committed upstream files.
			an.only = upstreamLocations
		default:
			continue
		}
		for _, p := range a.Path {
			re, err := globRegexp(p)
			if err != nil {
				return nil, fmt.Errorf("REUSE.toml: path %q: %w", p, err)
			}
			an.paths = append(an.paths, re)
		}
		out = append(out, an)
	}
	return out, nil
}

// upstreamLocations are where upstream files are committed unchanged: the
// locked archives of the charts' dependencies and the OCI manifests of
// those from OCI repositories.
var upstreamLocations = []*regexp.Regexp{
	regexp.MustCompile(`^charts/[^/]+/charts/[^/]+\.tgz$`),
	regexp.MustCompile(`^charts/platform/[^/]+/charts/[^/]+\.tgz$`),
	regexp.MustCompile(`^charts/officina-sdv/chart-manifests/[^/]+\.json$`),
}

// upstream reports whether an annotation declares upstream content: it
// overrides whatever the files say, with a licence and a copyright line.
func upstream(precedence, licence string, copyrights []string) bool {
	if precedence != "override" || strings.TrimSpace(licence) == "" {
		return false
	}
	for _, c := range copyrights {
		if strings.TrimSpace(c) != "" {
			return true
		}
	}
	return false
}

func hasCopyright(lines []string) bool {
	for _, l := range lines {
		if strings.Contains(l, copyright) {
			return true
		}
	}
	return false
}

func covered(annotations []annotation, rel string) bool {
	for _, a := range annotations {
		if a.only != nil && !matchesAny(a.only, rel) {
			continue
		}
		if matchesAny(a.paths, rel) {
			return true
		}
	}
	return false
}

func matchesAny(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// globRegexp converts a REUSE.toml path pattern: "*" matches within one path
// component, "**" matches across components, "\*" is a literal star.
func globRegexp(glob string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		switch c := glob[i]; {
		case c == '\\' && i+1 < len(glob) && glob[i+1] == '*':
			b.WriteString(`\*`)
			i++
		case c == '*' && i+1 < len(glob) && glob[i+1] == '*':
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

func run(_ context.Context, env *checks.Env) (checks.Report, error) {
	findings, err := Scan(env.RepoRoot, Options{IncludeUntracked: env.Option("include-untracked") == "true"})
	if err != nil {
		return checks.Report{}, err
	}
	if findings == nil {
		findings = []Finding{}
	}
	rep := checks.Report{Verdict: checks.Pass, Details: map[string]any{"files": findings}}
	if len(findings) > 0 {
		rep.Verdict = checks.Fail
		for _, f := range findings {
			rep.Observations = append(rep.Observations, f.Path+": "+f.Reason)
		}
	}
	return rep, nil
}

func init() {
	checks.Register(checks.Check{Name: "ci.spdx", Suite: checks.SuiteOffline, Run: run})
}

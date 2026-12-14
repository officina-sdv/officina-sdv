// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command prescan scans every image of the component lock by its digest for
// critical vulnerabilities, before the lab's promotion gate sees them. It is
// maintainer tooling run on a maintainer workstation (`make prescan`, local
// Docker and the scanner from the lock), never in public CI:
// the scanner downloads its vulnerability database at run time.
//
//	prescan --lock <file> --exceptions <file> [--scanner <path>] [--output text|json] [--date YYYY-MM-DD]
//
// It exits 0 only when every critical finding is covered by an unexpired
// exception for that component, and 1 otherwise, including when the scanner
// fails on any image.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
)

// scannerEntry is the name of the scanner's entry in the lock.
const scannerEntry = "trivy"

// scanTimeout bounds one image scan, database download included.
const scanTimeout = 30 * time.Minute

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

type component struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Digest string `json:"digest"`
}

type lockFile struct {
	Components []component `json:"components"`
}

type exception struct {
	Vulnerability string   `json:"vulnerability"`
	Components    []string `json:"components"`
	Expires       string   `json:"expires"`
}

type exceptionsFile struct {
	Exceptions []exception `json:"exceptions"`
}

// Finding is one critical finding on a locked image.
type Finding struct {
	Image         string `json:"image"`
	Digest        string `json:"digest"`
	Vulnerability string `json:"vulnerability"`
	Excepted      bool   `json:"excepted"`
}

// ScanError is a scanner failure on one image.
type ScanError struct {
	Image  string `json:"image"`
	Digest string `json:"digest"`
	Error  string `json:"error"`
}

// Result is the JSON output.
type Result struct {
	Findings []Finding   `json:"findings"`
	Errors   []ScanError `json:"errors"`
	Pass     bool        `json:"pass"`
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("prescan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lockPath := fs.String("lock", "", "component lock file")
	excPath := fs.String("exceptions", "", "vulnerability exceptions file")
	scanner := fs.String("scanner", "", "scanner binary (default: the lock's "+scannerEntry+" entry, from PATH)")
	output := fs.String("output", "text", "output format: text or json")
	date := fs.String("date", "", "date for exception expiry, YYYY-MM-DD (default: today, UTC)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if getenv("CI") == "true" {
		say(stderr, "prescan: refused with CI=true (maintainer tooling, never public CI)\n")
		return 2
	}
	if *lockPath == "" || *excPath == "" {
		say(stderr, "prescan: --lock and --exceptions are required\n")
		return 2
	}
	if *output != "text" && *output != "json" {
		say(stderr, "prescan: --output must be text or json, not %q\n", *output)
		return 2
	}
	today := time.Now().UTC().Format(time.DateOnly)
	if *date != "" {
		if _, err := time.Parse(time.DateOnly, *date); err != nil {
			say(stderr, "prescan: --date: %v\n", err)
			return 2
		}
		today = *date
	}

	var lock lockFile
	if err := load(*lockPath, "components-lock", &lock); err != nil {
		say(stderr, "prescan: %v\n", err)
		return 2
	}
	var exc exceptionsFile
	if err := load(*excPath, "vulnerability-exceptions", &exc); err != nil {
		say(stderr, "prescan: %v\n", err)
		return 2
	}
	bin := *scanner
	if bin == "" {
		if !hasEntry(lock, scannerEntry) {
			say(stderr, "prescan: the lock has no %s entry for the scanner\n", scannerEntry)
			return 2
		}
		bin = scannerEntry
	}

	res := scan(lock, exc, bin, today)
	if *output == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		printText(stdout, res)
	}
	if !res.Pass {
		return 1
	}
	return 0
}

func load(path, schema string, into any) error {
	data, err := os.ReadFile(path) //nolint:gosec // path comes from the command line
	if err != nil {
		return err
	}
	if err := schemas.ValidateYAML(schema, data); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, into); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func hasEntry(lock lockFile, name string) bool {
	for _, c := range lock.Components {
		if c.Name == name {
			return true
		}
	}
	return false
}

func scan(lock lockFile, exc exceptionsFile, bin, today string) Result {
	res := Result{Findings: []Finding{}, Errors: []ScanError{}}
	for _, c := range lock.Components {
		if c.Kind != "image" {
			continue
		}
		ref := strings.TrimSuffix(c.Source, "/") + "@" + c.Digest
		ids, err := scanImage(bin, ref)
		if err != nil {
			res.Errors = append(res.Errors, ScanError{Image: c.Name, Digest: c.Digest, Error: err.Error()})
			continue
		}
		for _, id := range ids {
			res.Findings = append(res.Findings, Finding{
				Image: c.Name, Digest: c.Digest, Vulnerability: id,
				Excepted: covered(exc, c.Name, id, today),
			})
		}
	}
	res.Pass = len(res.Errors) == 0
	for _, f := range res.Findings {
		if !f.Excepted {
			res.Pass = false
		}
	}
	return res
}

// covered reports whether an unexpired exception lists the vulnerability for
// the component. An exception is valid through its expiry date.
func covered(exc exceptionsFile, image, id, today string) bool {
	for _, e := range exc.Exceptions {
		if e.Vulnerability != id || e.Expires < today {
			continue
		}
		for _, n := range e.Components {
			if n == image {
				return true
			}
		}
	}
	return false
}

type report struct {
	Results []struct {
		Vulnerabilities []struct {
			VulnerabilityID string `json:"VulnerabilityID"`
			Severity        string `json:"Severity"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// scanImage runs the scanner on one image reference by digest and returns the
// sorted, de-duplicated IDs of its critical findings.
func scanImage(bin, ref string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "image", "--format", "json", "--severity", "CRITICAL", "--quiet", ref)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if msg == "" {
			return nil, fmt.Errorf("scanner: %w", err)
		}
		return nil, fmt.Errorf("scanner: %w: %s", err, msg)
	}
	var r report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		return nil, fmt.Errorf("scanner output: %w", err)
	}
	seen := map[string]bool{}
	var ids []string
	for _, res := range r.Results {
		for _, v := range res.Vulnerabilities {
			if !strings.EqualFold(v.Severity, "CRITICAL") || v.VulnerabilityID == "" || seen[v.VulnerabilityID] {
				continue
			}
			seen[v.VulnerabilityID] = true
			ids = append(ids, v.VulnerabilityID)
		}
	}
	if len(ids) == 0 && len(r.Results) == 0 && !bytes.Contains(out.Bytes(), []byte("Results")) {
		return nil, errors.New("scanner output has no results section")
	}
	sort.Strings(ids)
	return ids, nil
}

// say writes to a terminal stream; a failed write has nowhere to be reported.
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}

func printText(w io.Writer, res Result) {
	for _, f := range res.Findings {
		state := "NOT EXCEPTED"
		if f.Excepted {
			state = "excepted"
		}
		say(w, "%s\t%s\t%s\t%s\n", f.Image, f.Digest, f.Vulnerability, state)
	}
	for _, e := range res.Errors {
		say(w, "%s\t%s\tscan error: %s\n", e.Image, e.Digest, e.Error)
	}
	uncovered := 0
	for _, f := range res.Findings {
		if !f.Excepted {
			uncovered++
		}
	}
	if res.Pass {
		say(w, "prescan: pass (%d critical findings, all covered by an unexpired exception)\n", len(res.Findings))
		return
	}
	say(w, "prescan: fail (%d critical findings not covered, %d scan errors)\n", uncovered, len(res.Errors))
}

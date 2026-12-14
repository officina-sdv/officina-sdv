// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package docscommands is the conformance scenario conf.docs-commands: every
// command shown in the documentation behaves as documented. Before anything
// runs, every registry entry is classified again and an entry registered
// weaker than its rule fails the check. Plain entries (no browser, no
// terminal, not destructive) run on the test lab in page order, one fresh
// shell per command in one temporary working directory per page, with their
// placeholders replaced (from the lab and from the files and values that
// the runner's preparation took from earlier checks of the run) and the
// shell functions they call defined first. Every other entry is confirmed
// against a scenario that passed earlier in the same run and reports that it
// ran the same command form; contributor entries are confirmed against the
// offline checks of the run, which declare their forms in their tests.
package docscommands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	cidocs "github.com/officina-sdv/officina-sdv/conformance/checks/ci/docscommands"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
)

// Name is the public name of the check.
const Name = "conf.docs-commands"

// Check is the registration of conf.docs-commands.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// Output is what a shell run returned.
type Output struct {
	ExitCode       int
	Stdout, Stderr string
}

// Shell runs one script in a directory.
type Shell interface {
	Run(ctx context.Context, dir, script string, env []string) (Output, error)
}

// Bash runs scripts with bash.
type Bash struct{}

// Run implements Shell.
func (Bash) Run(ctx context.Context, dir, script string, env []string) (Output, error) {
	cmd := exec.CommandContext(ctx, "bash", "-c", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	res := Output{Stdout: out.String(), Stderr: errOut.String()}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	return res, err
}

// Input is what the check reads.
type Input struct {
	// Root is the repository checkout.
	Root string
	Lab  checks.Lab
	// Earlier are the results of the checks that ran before in this run.
	Earlier []checks.Result
	Shell   Shell
	// Options give placeholder values as "docs.<placeholder>", the prepared
	// directory and the deferred checks.
	Options map[string]string
	// Env is the run entries' environment from the preparation (secrets,
	// in memory only).
	Env []string
}

// OptionDeferred lists the checks whose entries the install run of a
// sequence defers to later runs.
const OptionDeferred = "docs-deferred"

// deferrable are the only checks whose entries may be deferred: a destroy
// wipes the lab, so its runs follow the install run.
var deferrable = map[string]bool{"conf.destroy-guard": true}

// Deferred is an entry left to a later run of the sequence.
type Deferred struct {
	Check   string `json:"check"`
	Page    string `json:"page"`
	Command string `json:"command"`
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	in := Input{Root: env.RepoRoot, Lab: env.Lab, Earlier: env.EarlierResults(), Shell: Bash{}, Options: env.Options}
	if b, ok := env.Share.Get(shareDocsEnv); ok {
		if err := json.Unmarshal(b, &in.Env); err != nil {
			return checks.Report{}, fmt.Errorf("prepared environment: %w", err)
		}
	}
	return Evaluate(ctx, in)
}

var levels = map[string]int{cidocs.InteractiveNone: 0, cidocs.InteractivePTY: 1, cidocs.InteractiveBrowser: 2}

func label(e cidocs.Entry) string { return e.Page + ": " + e.Command }

func loadRegistry(root string) ([]cidocs.Entry, error) {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(cidocs.RegistryPath))) //nolint:gosec // inside the checkout
	if err != nil {
		return nil, err
	}
	var doc struct {
		Commands []cidocs.Entry `json:"commands"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", cidocs.RegistryPath, err)
	}
	return doc.Commands, nil
}

// weaker lists the entries registered weaker than their classification rule.
func weaker(entries []cidocs.Entry) []string {
	var out []string
	for _, e := range entries {
		if e.Kind != cidocs.KindCommand {
			continue
		}
		d, i := cidocs.RequiredFor(e)
		if d && !e.Destructive {
			out = append(out, label(e)+": registered as not destructive, the classification rules make it destructive")
		}
		if levels[i] > levels[e.Interactive] {
			out = append(out, fmt.Sprintf("%s: registered as interactive %s, the classification rules need %s", label(e), e.Interactive, i))
		}
	}
	return out
}

// runnable reports a plain entry the check runs itself.
func runnable(e cidocs.Entry) bool {
	return e.Kind == cidocs.KindCommand && e.Check == Name && e.Interactive == cidocs.InteractiveNone && !e.Destructive
}

type pageKey struct{ page, key string }

// Evaluate runs the check and applies its rules.
func Evaluate(ctx context.Context, in Input) (checks.Report, error) {
	if in.Lab.ConfigPath == "" && in.Lab.Name == "" {
		return checks.Report{}, checks.Unreachable("test lab", errors.New("no lab for this run"))
	}
	entries, err := loadRegistry(in.Root)
	if err != nil {
		return checks.Report{}, err
	}
	if len(entries) == 0 {
		return checks.Report{Verdict: checks.Fail, Observations: []string{"the documented-commands registry is empty"}}, nil
	}
	if w := weaker(entries); len(w) > 0 {
		return checks.Report{Verdict: checks.Fail, Observations: w, Details: map[string]any{"run": 0, "delegated": 0}}, nil
	}
	deferChecks := map[string]bool{}
	if v := in.Options[OptionDeferred]; v != "" {
		var refused []string
		for _, c := range strings.Split(v, ",") {
			c = strings.TrimSpace(c)
			if !deferrable[c] {
				refused = append(refused, OptionDeferred+": "+c+" cannot be deferred; only conf.destroy-guard can")
				continue
			}
			deferChecks[c] = true
		}
		if len(refused) > 0 {
			return checks.Report{Verdict: checks.Fail, Observations: refused, Details: map[string]any{"run": 0, "delegated": 0}}, nil
		}
	}
	deferred := []Deferred{}
	markers, err := cidocs.Markers(in.Root)
	if err != nil {
		return checks.Report{}, err
	}
	// Offline checks declare their forms with markers; scenarios report the
	// forms they ran in this run.
	forms := map[string]map[string]bool{}
	for c, fs := range markers {
		if !strings.HasPrefix(c, "ci.") {
			continue
		}
		forms[c] = map[string]bool{}
		for _, f := range fs {
			forms[c][cidocs.Key(f)] = true
		}
	}
	results := map[string]checks.Verdict{}
	for _, r := range in.Earlier {
		results[r.Name] = r.Verdict
		if strings.HasPrefix(r.Name, "conf.") {
			forms[r.Name] = map[string]bool{}
			for _, f := range reportedForms(r) {
				forms[r.Name][cidocs.Key(f)] = true
			}
		}
	}
	prepared := Prepared{Values: map[string]string{}, Missing: map[string]string{}}
	if dir := in.Options[OptionPrepared]; dir != "" {
		if prepared, err = LoadPrepared(dir); err != nil {
			return checks.Report{}, err
		}
	}
	// confirm checks a delegated entry against the run's results.
	confirm := func(e cidocs.Entry) string {
		v, ok := results[e.Check]
		switch {
		case e.Check == Name:
			return label(e) + ": " + Name + " cannot confirm itself; map the entry to the check that runs it"
		case !ok:
			return label(e) + ": " + e.Check + " did not run in this run"
		case v != checks.Pass:
			return label(e) + ": " + e.Check + " did not pass"
		case !forms[e.Check][cidocs.Key(e.Command)] && strings.HasPrefix(e.Check, "ci."):
			return label(e) + ": " + e.Check + " does not run this command form"
		case !forms[e.Check][cidocs.Key(e.Command)]:
			return label(e) + ": " + e.Check + " did not run this command form in this run"
		}
		return ""
	}

	byKey := map[pageKey]cidocs.Entry{}
	functionEntries := map[pageKey]bool{} // page and function name
	var pages []string
	seenPage := map[string]bool{}
	for _, e := range entries {
		byKey[pageKey{e.Page, cidocs.Key(e.Command)}] = e
		if g := functionNameRE.FindStringSubmatch(e.Command); e.Kind == cidocs.KindFunction && g != nil {
			functionEntries[pageKey{e.Page, g[1]}] = true
		}
		if !seenPage[e.Page] {
			seenPage[e.Page] = true
			pages = append(pages, e.Page)
		}
	}
	cmds := map[string][]cidocs.Command{}
	functions := map[string]string{} // name -> definition
	for _, p := range pages {
		data, err := os.ReadFile(filepath.Join(in.Root, filepath.FromSlash(p))) //nolint:gosec // documentation page of the checkout
		if err != nil {
			return checks.Report{}, err
		}
		cs, err := cidocs.Extract(p, data)
		if err != nil {
			return checks.Report{}, err
		}
		cmds[p] = cs
		for _, c := range cs {
			if c.Kind == cidocs.KindFunction && functionEntries[pageKey{p, c.Name}] {
				functions[c.Name] = c.Text
			}
		}
	}
	// A run entry with a nested command that is not itself a run entry is
	// delegated with it.
	runs := func(page string, c cidocs.Command) bool {
		e, ok := byKey[pageKey{page, cidocs.Key(c.Text)}]
		if !ok || !runnable(e) {
			return false
		}
		for _, n := range c.Nested {
			if ne, ok := byKey[pageKey{page, cidocs.Key(n)}]; !ok || !runnable(ne) {
				return false
			}
		}
		return true
	}

	var problems []string
	ran, delegated := 0, 0
	for _, e := range entries {
		if e.Kind == cidocs.KindFunction || runnable(e) {
			continue
		}
		if deferChecks[e.Check] {
			deferred = append(deferred, Deferred{Check: e.Check, Page: e.Page, Command: e.Command})
			continue
		}
		delegated++
		if p := confirm(e); p != "" {
			problems = append(problems, p)
		}
	}
	lab := readLab(in.Lab.ConfigPath)
	for _, p := range pages {
		dir, err := os.MkdirTemp("", "officina-docs-")
		if err != nil {
			return checks.Report{}, err
		}
		if err := prepared.copyFiles(dir); err != nil {
			_ = os.RemoveAll(dir)
			return checks.Report{}, err
		}
		state := filepath.Join(dir, ".officina-docs-cwd")
		for _, c := range cmds[p] {
			if c.Kind != cidocs.KindCommand {
				continue
			}
			e, ok := byKey[pageKey{p, cidocs.Key(c.Text)}]
			if !ok || !runs(p, c) {
				if ok && runnable(e) {
					// A run entry with a nested command that is not a run
					// entry: this check cannot run it.
					delegated++
					problems = append(problems, label(e)+": a nested command is not a run entry")
				}
				continue
			}
			text, missing := substitute(c.Text, e, in, lab, prepared)
			if missing != "" {
				problems = append(problems, label(e)+": no value for "+missing)
				continue
			}
			script := build(state, text, functions)
			out, err := in.Shell.Run(ctx, dir, script, in.Env)
			ran++
			if err != nil {
				problems = append(problems, label(e)+": "+err.Error())
				continue
			}
			if out.ExitCode != 0 {
				problems = append(problems, fmt.Sprintf("%s: exit status %d: %s", label(e), out.ExitCode, strings.TrimSpace(out.Stderr)))
			}
		}
		_ = os.RemoveAll(dir)
	}
	rep := checks.Report{Verdict: checks.Pass, Details: map[string]any{"run": ran, "delegated": delegated, "deferred": deferred}}
	if len(problems) > 0 {
		rep.Verdict, rep.Observations = checks.Fail, problems
	}
	return rep, nil
}

// build makes one script: back to the page's current directory, the
// functions the command calls, the command, then the directory kept for the
// next command of the page.
func build(state, command string, functions map[string]string) string {
	var b strings.Builder
	q := strconv.Quote(state)
	b.WriteString("if [ -f " + q + " ]; then cd \"$(cat " + q + ")\" || exit 1; fi\n")
	words := strings.Fields(command)
	for name, def := range functions {
		for _, w := range words {
			if w == name {
				b.WriteString(def + "\n")
				break
			}
		}
	}
	b.WriteString(command + "\n")
	b.WriteString("officina_docs_status=$?\npwd > " + q + "\nexit $officina_docs_status\n")
	return b.String()
}

var functionNameRE = regexp.MustCompile(`^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*\(\)`)

var placeholderRE = regexp.MustCompile(`<[a-z][a-z0-9._-]*(?: [a-z0-9._-]+)*>`)

// substitute replaces the placeholders of a command: from the run's options
// ("docs.<placeholder>"), the prepared values named by the entry's
// substitution, the lab file, or the lab configuration; it returns the first
// placeholder without a value, with its description and why it is missing.
func substitute(command string, e cidocs.Entry, in Input, lab map[string]any, prepared Prepared) (string, string) {
	missing := ""
	out := placeholderRE.ReplaceAllStringFunc(command, func(ph string) string {
		if v := in.Options["docs."+ph]; v != "" {
			return v
		}
		desc := e.Substitutions[ph]
		if v := prepared.Values[desc]; v != "" {
			return v
		}
		switch {
		case desc == "lab file name":
			if in.Lab.Name != "" {
				return in.Lab.Name
			}
		case desc == "lab file dnsZone":
			if in.Lab.DNSZone != "" {
				return in.Lab.DNSZone
			}
		case strings.HasPrefix(desc, "lab configuration "):
			if v, ok := lookup(lab, strings.TrimPrefix(desc, "lab configuration ")); ok {
				return v
			}
		}
		if missing == "" {
			missing = ph
			switch why := prepared.Missing[desc]; {
			case why != "":
				missing += " (" + desc + ": " + why + ")"
			case desc != "":
				missing += " (" + desc + ")"
			}
		}
		return ph
	})
	return out, missing
}

// reportedForms returns the documented command forms a scenario reported.
func reportedForms(r checks.Result) []string {
	switch v := r.Details[confkit.DocsDetail].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func readLab(path string) map[string]any {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // the run's lab configuration
	if err != nil {
		return nil
	}
	var m map[string]any
	if yaml.Unmarshal(data, &m) != nil {
		return nil
	}
	return m
}

var indexRE = regexp.MustCompile(`^([A-Za-z0-9_-]+)\[(\d+)\]$`)

// lookup reads a dotted path such as servers[0].address.
func lookup(m map[string]any, path string) (string, bool) {
	var cur any = m
	for _, part := range strings.Split(path, ".") {
		idx := -1
		if g := indexRE.FindStringSubmatch(part); g != nil {
			part = g[1]
			idx, _ = strconv.Atoi(g[2])
		}
		obj, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		if cur, ok = obj[part]; !ok {
			return "", false
		}
		if idx >= 0 {
			list, ok := cur.([]any)
			if !ok || idx >= len(list) {
				return "", false
			}
			cur = list[idx]
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case float64, bool:
		return fmt.Sprint(v), true
	}
	return "", false
}

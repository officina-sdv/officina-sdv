// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package docscommands implements the offline check ci.docs-commands: every
// command in a fenced sh or shell block of the documentation must be
// registered in conformance/docs-commands.yaml with the fields that the
// conformance check runs it with.
package docscommands

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Name is the public name of the check.
const Name = "ci.docs-commands"

// Interactive levels, from weakest to strongest.
const (
	InteractiveNone    = "none"
	InteractivePTY     = "pty"
	InteractiveBrowser = "browser"
)

// Entry kinds.
const (
	KindCommand  = "command"
	KindFunction = "function"
)

// RegistryPath is the registry file, relative to the repository root.
const RegistryPath = "conformance/docs-commands.yaml"

// markerPrefix starts a line comment in a _test.go file that declares the
// command form an offline check runs: "<prefix> <check> <command form>".
var markerPrefix = "//" + "officina:docs-command "

// contributorPages are the pages whose commands may map to offline checks.
var contributorPages = map[string]bool{
	"docs/contributing.md":       true,
	"docs/branching_strategy.md": true,
}

// offlineChecks are the public offline checks.
var offlineChecks = []string{
	"ci.charts", "ci.docs-commands", "ci.exceptions", "ci.lint", "ci.lockcheck", "ci.policy-tests",
	"ci.repro", "ci.schemas", "ci.signoff", "ci.spdx", "ci.unit",
}

// conformanceChecks are the public conformance checks that documented
// commands on user and operator pages may map to.
var conformanceChecks = []string{
	"conf.argo-server-sso", "conf.argocd-sso", "conf.artefact-mismatch", "conf.audit-device-redundancy", "conf.ceph-node-loss",
	"conf.cert-renewal", "conf.concurrent", "conf.config-invalid", "conf.destroy-guard", "conf.docs-commands",
	"conf.drift", "conf.evidence-unavailable", "conf.first-admin", "conf.handshake-rerun",
	"conf.harbor-break-glass", "conf.idempotent", "conf.image-scan-block", "conf.install-time",
	"conf.interrupted", "conf.keycloak-break-glass", "conf.no-secret-leak", "conf.node-remove",
	"conf.operator-auth", "conf.plan-readonly", "conf.pools", "conf.preflight", "conf.restart-all",
	"conf.s3-gate", "conf.secret-rotation", "conf.test-lab", "conf.unseal-recovery",
}

var entryFields = []string{"command", "page", "check", "kind", "preconditions", "substitutions", "interactive", "destructive"}

// Entry is one registered documented command.
type Entry struct {
	Command       string            `json:"command"`
	Page          string            `json:"page"`
	Check         string            `json:"check"`
	Kind          string            `json:"kind"`
	Preconditions []string          `json:"preconditions"`
	Substitutions map[string]string `json:"substitutions"`
	Interactive   string            `json:"interactive"`
	Destructive   bool              `json:"destructive"`
}

// Command is one command extracted from a documentation page.
type Command struct {
	// Text is the command form: continuations joined, comments dropped, and
	// command substitutions kept in place.
	Text string
	// Kind is KindCommand or KindFunction (a function definition).
	Kind string
	// Name is the function name for KindFunction.
	Name string
	// Page is the page path relative to the repository root.
	Page string
	// Line is the line of the page where the command starts.
	Line int
	// Nested lists the commands found inside command substitutions.
	Nested []string
	// Placeholders lists the <placeholder> names used in the command.
	Placeholders []string
}

// Finding is one reason why the documentation and the registry disagree.
type Finding struct {
	Page    string
	Command string
	Reason  string
	line    int
}

func (f Finding) String() string { return f.Page + ": " + f.Command + ": " + f.Reason }

// Config selects what the check reads.
type Config struct {
	// Root is the repository root.
	Root string
	// Registry is the registry file; RegistryPath under Root when empty.
	Registry string
}

// Placeholders are lower-case words in angle brackets, for example <zone> or
// <alert id>. They are not valid shell, so they are replaced by tokens while
// a command is parsed.
var placeholderRE = regexp.MustCompile(`<[a-z][a-z0-9._-]*(?: [a-z0-9._-]+)*>`)

var continuationRE = regexp.MustCompile(`[ \t]*\\\n[ \t]*`)

type masked struct {
	text   string
	tokens map[string]string // token -> placeholder
	order  []string          // placeholders in order of appearance
}

func mask(s string) masked {
	m := masked{tokens: map[string]string{}}
	seen := map[string]bool{}
	byPh := map[string]string{}
	m.text = placeholderRE.ReplaceAllStringFunc(s, func(ph string) string {
		tok, ok := byPh[ph]
		if !ok {
			tok = "OFFICINAPH" + strconv.Itoa(len(byPh)) + "X"
			byPh[ph] = tok
			m.tokens[tok] = ph
		}
		if !seen[ph] {
			seen[ph] = true
			m.order = append(m.order, ph)
		}
		return tok
	})
	return m
}

func (m masked) restore(s string) string {
	for tok, ph := range m.tokens {
		s = strings.ReplaceAll(s, tok, ph)
	}
	return s
}

func parser() *syntax.Parser { return syntax.NewParser(syntax.Variant(syntax.LangBash)) }

func printNode(n syntax.Node, minify bool) string {
	var opts []syntax.PrinterOption
	if minify {
		opts = append(opts, syntax.Minify(true))
	}
	var b bytes.Buffer
	if err := syntax.NewPrinter(opts...).Print(&b, n); err != nil {
		return ""
	}
	return strings.TrimSpace(b.String())
}

// key normalises a command form for comparison: parsed and printed in a
// compact form, so that whitespace and line breaks do not matter.
func key(s string) string {
	m := mask(s)
	f, err := parser().Parse(strings.NewReader(m.text), "")
	if err != nil {
		return strings.Join(strings.Fields(continuationRE.ReplaceAllString(s, " ")), " ")
	}
	parts := make([]string, 0, len(f.Stmts))
	for _, st := range f.Stmts {
		parts = append(parts, continuationRE.ReplaceAllString(printNode(st, true), " "))
	}
	return m.restore(strings.Join(parts, ";"))
}

// Key normalises a command form for comparison (whitespace and line breaks
// do not matter).
func Key(s string) string { return key(s) }

// Extract returns the commands of the fenced sh and shell blocks of a page.
func Extract(page string, markdown []byte) ([]Command, error) {
	var out []Command
	sc := bufio.NewScanner(bytes.NewReader(markdown))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var (
		inBlock, wanted bool
		fence           string
		start           int
		body            strings.Builder
	)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if !inBlock {
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				fence = trimmed[:3]
				info := strings.Fields(strings.TrimLeft(trimmed, fence[:1]))
				wanted = len(info) > 0 && (info[0] == "sh" || info[0] == "shell")
				inBlock, start = true, n+1
				body.Reset()
			}
			continue
		}
		if strings.HasPrefix(trimmed, fence) && strings.Trim(trimmed, fence[:1]) == "" {
			inBlock = false
			if wanted {
				cmds, err := extractBlock(page, body.String(), start)
				if err != nil {
					return nil, err
				}
				out = append(out, cmds...)
			}
			continue
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if inBlock {
		return nil, fmt.Errorf("%s: unterminated code block at line %d", page, start-1)
	}
	return out, nil
}

func extractBlock(page, src string, firstLine int) ([]Command, error) {
	m := mask(src)
	f, err := parser().Parse(strings.NewReader(m.text), page)
	if err != nil {
		return nil, fmt.Errorf("%s: shell block at line %d: %w", page, firstLine, err)
	}
	var out []Command
	for _, st := range f.Stmts {
		c := Command{Page: page, Line: firstLine + int(st.Pos().Line()) - 1, Kind: KindCommand}
		if fd, ok := st.Cmd.(*syntax.FuncDecl); ok {
			c.Kind = KindFunction
			c.Name = fd.Name.Value
			c.Text = m.restore(printNode(st, false))
		} else {
			c.Text = m.restore(continuationRE.ReplaceAllString(printNode(st, false), " "))
			c.Nested = nestedCommands(st, m)
		}
		c.Placeholders = mask(c.Text).order
		out = append(out, c)
	}
	return out, nil
}

func nestedCommands(st *syntax.Stmt, m masked) []string {
	var out []string
	syntax.Walk(st, func(n syntax.Node) bool {
		if cs, ok := n.(*syntax.CmdSubst); ok {
			for _, inner := range cs.Stmts {
				out = append(out, m.restore(continuationRE.ReplaceAllString(printNode(inner, false), " ")))
			}
		}
		return true
	})
	return out
}

func level(i string) int {
	switch i {
	case InteractiveNone:
		return 0
	case InteractivePTY:
		return 1
	case InteractiveBrowser:
		return 2
	}
	return -1
}

func maxLevel(a, b string) string {
	if level(b) > level(a) {
		return b
	}
	return a
}

// Required returns the classification that a command form needs: whether it
// must be registered as destructive, and the weakest interactive level it may
// be registered with. Commands inside command substitutions are classified on
// their own entries.
func Required(command string) (destructive bool, interactive string) {
	interactive = InteractiveNone
	m := mask(command)
	f, err := parser().Parse(strings.NewReader(m.text), "")
	if err != nil {
		return false, interactive
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.CmdSubst, *syntax.FuncDecl:
			return false
		case *syntax.Stmt:
			for _, r := range x.Redirs {
				switch r.Op {
				case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob:
					if r.Word != nil && outsideTemp(printNode(r.Word, false)) {
						destructive = true
					}
				}
			}
		case *syntax.CallExpr:
			d, i := classifyCall(words(x.Args))
			destructive = destructive || d
			interactive = maxLevel(interactive, i)
		}
		return true
	})
	return destructive, interactive
}

func words(ws []*syntax.Word) []string {
	out := make([]string, 0, len(ws))
	for _, w := range ws {
		out = append(out, printNode(w, false))
	}
	return out
}

func outsideTemp(target string) bool {
	t := strings.Trim(target, `"'`)
	switch {
	case t == "/dev/null" || t == "/dev/stdout" || t == "/dev/stderr":
		return false
	case strings.HasPrefix(t, "$TMPDIR") || strings.HasPrefix(t, "${TMPDIR"):
		return false
	}
	return strings.HasPrefix(t, "/") || strings.HasPrefix(t, "~") || strings.HasPrefix(t, "$HOME") || strings.HasPrefix(t, "${HOME")
}

func has(args []string, s string) bool {
	for _, a := range args {
		if a == s {
			return true
		}
	}
	return false
}

func classifyCall(args []string) (bool, string) {
	for len(args) > 0 && (args[0] == "sudo" || args[0] == "env" || strings.Contains(args[0], "=")) {
		args = args[1:]
	}
	if len(args) == 0 {
		return false, InteractiveNone
	}
	name, rest := path.Base(args[0]), args[1:]
	switch name {
	case "officina-bootloader":
		var sub []string
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				sub = append(sub, a)
			}
		}
		if len(sub) == 0 || sub[0] == "help" {
			return false, InteractiveNone
		}
		switch sub[0] {
		case "apply", "destroy":
			return true, InteractiveBrowser
		case "recover-unseal-key", "break-glass":
			return true, InteractivePTY
		case "alerts":
			if len(sub) > 1 && sub[1] == "ack" {
				return true, InteractiveBrowser
			}
		}
		return false, InteractiveBrowser
	case "openssl":
		if len(rest) > 0 && (rest[0] == "genpkey" || rest[0] == "ca" || (rest[0] == "req" && has(rest, "-x509"))) {
			return true, InteractiveNone
		}
	case "cosign":
		if len(rest) > 0 && rest[0] == "generate-key-pair" {
			return true, InteractiveNone
		}
	case "ssh-keygen":
		return true, InteractiveNone
	case "rm", "rmdir", "shred":
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") && outsideTemp(a) {
				return true, InteractiveNone
			}
		}
	case "cp", "mv", "install", "tee", "dd", "rsync":
		for _, a := range rest {
			a = strings.TrimPrefix(a, "of=")
			if !strings.HasPrefix(a, "-") && outsideTemp(a) {
				return true, InteractiveNone
			}
		}
	case "apt-get", "apt", "dnf", "yum", "apk", "pip", "pip3", "zypper", "brew", "snap":
		if has(rest, "install") || has(rest, "add") {
			return true, InteractiveNone
		}
	case "git":
		if len(rest) > 0 && rest[0] == "push" {
			return true, InteractiveNone
		}
	}
	return false, InteractiveNone
}

// signInByHelper reports whether an entry's preconditions state that the
// runner's sign-in helper completes the device sign-in. The deployer accepts
// no token, so a token precondition does not count.
func signInByHelper(preconditions []string) bool {
	for _, p := range preconditions {
		p = strings.ToLower(p)
		if strings.Contains(p, "sign-in helper") && strings.Contains(p, "device sign-in") {
			return true
		}
	}
	return false
}

// RequiredFor is Required for a registry entry: a deployer command needs no
// browser classification when the runner's sign-in helper completes its
// device sign-in, except login itself.
func RequiredFor(e Entry) (destructive bool, interactive string) {
	d, i := Required(e.Command)
	if i == InteractiveBrowser && signInByHelper(e.Preconditions) && !isLogin(e.Command) {
		i = InteractiveNone
	}
	return d, i
}

func isLogin(command string) bool {
	f := strings.Fields(command)
	return len(f) > 1 && path.Base(f[0]) == "officina-bootloader" && f[1] == "login"
}

// Markers returns, per offline check name, the command forms that the
// repository's tests declare they run (comment markers in _test.go files).
// Directories named testdata or starting with a dot are skipped.
func Markers(root string) (map[string][]string, error) {
	out := map[string][]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (d.Name() == "testdata" || d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		data, err := os.ReadFile(p) //nolint:gosec // walking the repository
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			rest, ok := strings.CutPrefix(strings.TrimSpace(line), markerPrefix)
			if !ok {
				continue
			}
			check, form, ok := strings.Cut(strings.TrimSpace(rest), " ")
			if !ok || strings.TrimSpace(form) == "" {
				continue
			}
			out[check] = append(out[check], strings.TrimSpace(form))
		}
		return nil
	})
	return out, err
}

type regEntry struct {
	Entry
	ok    bool // page and fields usable for matching
	used  bool
	index int
}

func loadRegistry(file string) ([]*regEntry, []Finding, error) {
	data, err := os.ReadFile(file) //nolint:gosec // registry path from the configuration
	if err != nil {
		return nil, nil, err
	}
	j, err := yaml.YAMLToJSON(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	var doc struct {
		Commands []map[string]json.RawMessage `json:"commands"`
	}
	dec := json.NewDecoder(bytes.NewReader(j))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	var entries []*regEntry
	var findings []Finding
	known := map[string]bool{}
	for _, f := range entryFields {
		known[f] = true
	}
	for i, raw := range doc.Commands {
		e := &regEntry{index: i, ok: true}
		cmdText := string(raw["command"])
		var problems []string
		for _, f := range entryFields {
			if _, ok := raw[f]; !ok {
				problems = append(problems, "missing field "+f)
			}
		}
		var unknown []string
		for k := range raw {
			if !known[k] {
				unknown = append(unknown, k)
			}
		}
		sort.Strings(unknown)
		for _, k := range unknown {
			problems = append(problems, "unknown field "+k)
		}
		b, _ := json.Marshal(raw)
		if err := json.Unmarshal(b, &e.Entry); err != nil {
			problems = append(problems, "invalid entry: "+err.Error())
			e.ok = false
		}
		if e.Command != "" {
			cmdText = e.Command
		}
		if e.Kind != KindCommand && e.Kind != KindFunction {
			problems = append(problems, fmt.Sprintf("kind %q is not command or function", e.Kind))
		}
		if level(e.Interactive) < 0 {
			problems = append(problems, fmt.Sprintf("interactive %q is not none, pty or browser", e.Interactive))
		}
		clean := path.Clean(e.Page)
		if e.Page == "" || path.IsAbs(e.Page) || clean == ".." || strings.HasPrefix(clean, "../") {
			problems = append(problems, fmt.Sprintf("page %q is outside the repository", e.Page))
			e.ok = false
		} else {
			e.Page = clean
		}
		if !knownCheck(e.Check) {
			problems = append(problems, "unknown check "+e.Check)
		}
		for _, p := range problems {
			findings = append(findings, Finding{Page: e.Page, Command: cmdText, Reason: "registry: " + p})
		}
		entries = append(entries, e)
	}
	return entries, findings, nil
}

func knownCheck(name string) bool {
	for _, c := range offlineChecks {
		if c == name {
			return true
		}
	}
	for _, c := range conformanceChecks {
		if c == name {
			return true
		}
	}
	return false
}

func discoverPages(root string) ([]string, error) {
	var pages []string
	if fi, err := os.Stat(filepath.Join(root, "README.md")); err == nil && fi.Mode().IsRegular() {
		pages = append(pages, "README.md")
	}
	docs := filepath.Join(root, "docs")
	if _, err := os.Stat(docs); err != nil {
		return pages, nil
	}
	err := filepath.WalkDir(docs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		pages = append(pages, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(pages[min(1, len(pages)):])
	return pages, err
}

// Verify compares the documentation under cfg.Root with the registry.
func Verify(cfg Config) ([]Finding, error) {
	regFile := cfg.Registry
	if regFile == "" {
		regFile = filepath.Join(cfg.Root, filepath.FromSlash(RegistryPath))
	}
	entries, findings, err := loadRegistry(regFile)
	if err != nil {
		return nil, err
	}
	markers, err := Markers(cfg.Root)
	if err != nil {
		return nil, err
	}
	markerKeys := map[string]map[string]bool{}
	for check, forms := range markers {
		markerKeys[check] = map[string]bool{}
		for _, f := range forms {
			markerKeys[check][key(f)] = true
		}
	}
	type pk struct{ page, key string }
	index := map[pk]*regEntry{}
	for _, e := range entries {
		if e.ok {
			index[pk{e.Page, key(e.Command)}] = e
		}
	}

	pages, err := discoverPages(cfg.Root)
	if err != nil {
		return nil, err
	}
	for _, p := range pages {
		data, err := os.ReadFile(filepath.Join(cfg.Root, filepath.FromSlash(p)))
		if err != nil {
			return nil, err
		}
		cmds, err := Extract(p, data)
		if err != nil {
			return nil, err
		}
		for _, c := range cmds {
			add := func(command, reason string) {
				findings = append(findings, Finding{Page: p, Command: command, Reason: reason, line: c.Line})
			}
			e := index[pk{p, key(c.Text)}]
			if e == nil {
				add(c.Text, "not registered in "+RegistryPath)
				continue
			}
			e.used = true
			if e.Kind != c.Kind && level(e.Interactive) >= 0 && (e.Kind == KindCommand || e.Kind == KindFunction) {
				add(c.Text, fmt.Sprintf("registered as kind %s, but it is a %s", e.Kind, c.Kind))
			}
			for _, ph := range c.Placeholders {
				if _, ok := e.Substitutions[ph]; !ok {
					add(c.Text, "placeholder "+ph+" has no substitutions entry")
				}
			}
			isCI := strings.HasPrefix(e.Check, "ci.")
			switch {
			case isCI && !contributorPages[p]:
				add(c.Text, "a command on a user page maps to the offline check "+e.Check+"; map it to a conformance check")
			case isCI && knownCheck(e.Check) && !markerKeys[e.Check][key(c.Text)]:
				add(c.Text, e.Check+" does not run this command form")
			}
			if c.Kind == KindCommand && level(e.Interactive) >= 0 {
				d, i := RequiredFor(Entry{Command: c.Text, Preconditions: e.Preconditions})
				if d && !e.Destructive {
					add(c.Text, "registered as not destructive, but the command is destructive")
				}
				if level(e.Interactive) < level(i) {
					add(c.Text, fmt.Sprintf("registered as interactive %s, but the command needs %s", e.Interactive, i))
				}
			}
			for _, n := range c.Nested {
				ne := index[pk{p, key(n)}]
				if ne == nil {
					add(n, "nested command not registered in "+RegistryPath)
					continue
				}
				ne.used = true
				if level(ne.Interactive) > level(e.Interactive) && level(e.Interactive) >= 0 {
					add(c.Text, fmt.Sprintf("registered as interactive %s, weaker than its nested command %q (%s)", e.Interactive, n, ne.Interactive))
				}
			}
		}
	}
	for _, e := range entries {
		if e.ok && !e.used {
			findings = append(findings, Finding{Page: e.Page, Command: e.Command, Reason: "registered, but not found on its page"})
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Page != findings[j].Page {
			return findings[i].Page < findings[j].Page
		}
		return findings[i].line < findings[j].line
	})
	return findings, nil
}

func run(_ context.Context, env *checks.Env) (checks.Report, error) {
	findings, err := Verify(Config{Root: env.RepoRoot})
	if err != nil {
		return checks.Report{}, err
	}
	rep := checks.Report{Verdict: checks.Pass, Details: map[string]any{"findings": len(findings)}}
	for _, f := range findings {
		rep.Observations = append(rep.Observations, f.String())
	}
	if len(findings) > 0 {
		rep.Verdict = checks.Fail
	}
	return rep, nil
}

func init() {
	checks.Register(checks.Check{Name: Name, Suite: checks.SuiteOffline, Run: run})
}

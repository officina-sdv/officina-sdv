// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/docscommands"
)

const fixtures = "../../../testdata/docs"

// marker builds a docs-command marker line without writing one into this
// file, so that the repository's own scan does not pick these up.
func marker(check, command string) string {
	return "//" + "officina:docs-command " + check + " " + command
}

const mdHeader = "<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->\n<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n"

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// entry renders one registry entry in YAML.
func entry(command, page, check, kind, interactive string, destructive bool, subs map[string]string) string {
	var b strings.Builder
	b.WriteString("  - command: '" + strings.ReplaceAll(command, "'", "''") + "'\n")
	b.WriteString("    page: " + page + "\n")
	b.WriteString("    check: " + check + "\n")
	b.WriteString("    kind: " + kind + "\n")
	b.WriteString("    preconditions: []\n")
	if len(subs) == 0 {
		b.WriteString("    substitutions: {}\n")
	} else {
		b.WriteString("    substitutions:\n")
		keys := make([]string, 0, len(subs))
		for k := range subs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString("      '" + k + "': " + subs[k] + "\n")
		}
	}
	b.WriteString("    interactive: " + interactive + "\n")
	if destructive {
		b.WriteString("    destructive: true\n")
	} else {
		b.WriteString("    destructive: false\n")
	}
	return b.String()
}

func registry(entries ...string) string {
	return "# SPDX-License-Identifier: Apache-2.0\ncommands:\n" + strings.Join(entries, "")
}

func page(blocks ...string) string {
	var b strings.Builder
	b.WriteString(mdHeader + "# Page\n\n")
	for _, blk := range blocks {
		b.WriteString("```sh\n" + blk + "\n```\n\n")
	}
	return b.String()
}

func verify(t *testing.T, root string) []docscommands.Finding {
	t.Helper()
	findings, err := docscommands.Verify(docscommands.Config{Root: root, Registry: filepath.Join(root, "docs-commands.yaml")})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return findings
}

func TestFixtures(t *testing.T) {
	type want struct {
		command string // substring of the finding's command ("" for any)
		reason  string // substring of the finding's reason
	}
	cases := map[string][]want{
		"registered":                nil,
		"shell-function":            nil,
		"nested-substitution":       nil,
		"unregistered":              {{"curl", "not registered"}},
		"unknown-check":             {{"sha256sum", "unknown check"}},
		"contributor-ci-mapping":    {{"git commit -s", "does not run"}},
		"user-page-ci-mapping":      {{"make lint", "user page"}},
		"unregistered-nested":       {{"officina-bootloader login --print-token", "not registered"}},
		"destructive-misclassified": {{"destroy", "destructive"}},
		"interactive-misclassified": {{"recover-unseal-key", "interactive"}},
		"missing-substitution":      {{"openssl", "<ca certificate>"}},
	}
	entries, err := os.ReadDir(fixtures)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(cases) {
		t.Errorf("fixture directories: got %d, want %d", len(entries), len(cases))
	}
	for name, wants := range cases {
		t.Run(name, func(t *testing.T) {
			findings := verify(t, filepath.Join(fixtures, name))
			if len(findings) != len(wants) {
				t.Fatalf("findings: got %v, want %d", findings, len(wants))
			}
			for i, w := range wants {
				f := findings[i]
				if !strings.Contains(f.Command, w.command) || !strings.Contains(f.Reason, w.reason) {
					t.Errorf("finding %q, want command containing %q and reason containing %q", f.String(), w.command, w.reason)
				}
			}
		})
	}
}

func TestExtract(t *testing.T) {
	md := mdHeader + "# Page\n\n" +
		"```sh\n" +
		"# a comment\n" +
		"sha256sum -c \\\n  MANIFEST.sha256   # trailing comment\n" +
		"curl -sS https://example.org | head -n 1\n" +
		"officina-bootloader() {\n  docker run --rm \"$IMAGE\" \"$@\"\n}\n" +
		"officina-bootloader versions\n" +
		"echo \"$(officina-bootloader login --print-token)\" `date -u`\n" +
		"openssl x509 -in <ca certificate> -noout -subject\n" +
		"```\n\n" +
		"```bash\nnot-extracted --bash\n```\n\n" +
		"```text\nnot-extracted --text\n```\n\n" +
		"```shell\nmake lint\n```\n"
	cmds, err := docscommands.Extract("docs/page.md", []byte(md))
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	var texts []string
	for _, c := range cmds {
		texts = append(texts, c.Text)
		if c.Page != "docs/page.md" {
			t.Errorf("%q: page %q", c.Text, c.Page)
		}
		if c.Line <= 0 {
			t.Errorf("%q: no line", c.Text)
		}
	}
	if len(cmds) != 7 {
		t.Fatalf("commands: got %d %q, want 7", len(cmds), texts)
	}
	if cmds[0].Text != "sha256sum -c MANIFEST.sha256" {
		t.Errorf("continuation and comments: got %q", cmds[0].Text)
	}
	if cmds[1].Text != "curl -sS https://example.org | head -n 1" {
		t.Errorf("pipeline is one command: got %q", cmds[1].Text)
	}
	if cmds[2].Kind != docscommands.KindFunction || cmds[2].Name != "officina-bootloader" || !strings.Contains(cmds[2].Text, "docker run") {
		t.Errorf("function definition: got %+v", cmds[2])
	}
	if cmds[3].Kind != docscommands.KindCommand || cmds[3].Text != "officina-bootloader versions" {
		t.Errorf("function call: got %+v", cmds[3])
	}
	if got, want := cmds[4].Nested, []string{"officina-bootloader login --print-token", "date -u"}; !reflect.DeepEqual(got, want) {
		t.Errorf("nested commands: got %q, want %q", got, want)
	}
	if !strings.Contains(cmds[4].Text, "$(officina-bootloader login --print-token)") {
		t.Errorf("substitution not kept in place: %q", cmds[4].Text)
	}
	if got := cmds[5].Placeholders; !reflect.DeepEqual(got, []string{"<ca certificate>"}) {
		t.Errorf("placeholders: got %q", got)
	}
	if cmds[5].Text != "openssl x509 -in <ca certificate> -noout -subject" {
		t.Errorf("placeholder text: got %q", cmds[5].Text)
	}
	if cmds[6].Text != "make lint" {
		t.Errorf("shell block: got %q", cmds[6].Text)
	}
}

func TestClassification(t *testing.T) {
	cases := []struct {
		command     string
		destructive bool
		interactive string
	}{
		{"officina-bootloader apply", true, docscommands.InteractiveBrowser},
		{"officina-bootloader destroy --confirm-lab lab1 --export-to /mnt/export", true, docscommands.InteractiveBrowser},
		{"officina-bootloader recover-unseal-key", true, docscommands.InteractivePTY},
		{"officina-bootloader break-glass harbor", true, docscommands.InteractivePTY},
		{"officina-bootloader break-glass keycloak", true, docscommands.InteractivePTY},
		{"officina-bootloader alerts ack 01JBQ5X0000000000000000000", true, docscommands.InteractiveBrowser},
		{"officina-bootloader login", false, docscommands.InteractiveBrowser},
		{"officina-bootloader login --print-token", false, docscommands.InteractiveBrowser},
		{"officina-bootloader versions", false, docscommands.InteractiveBrowser},
		{"officina-bootloader --help", false, docscommands.InteractiveNone},
		{"openssl genpkey -algorithm ed25519 -out ca.key", true, docscommands.InteractiveNone},
		{"openssl req -x509 -new -key ca.key -out ca.pem -subj /CN=lab", true, docscommands.InteractiveNone},
		{"openssl ca -config ca.cnf -in req.csr -out cert.pem", true, docscommands.InteractiveNone},
		{"cosign generate-key-pair", true, docscommands.InteractiveNone},
		{"ssh-keygen -t ed25519 -f lab_key", true, docscommands.InteractiveNone},
		{"rm -rf /var/lib/officina-bootloader/handover", true, docscommands.InteractiveNone},
		{"mv recovery.txt /media/usb/", true, docscommands.InteractiveNone},
		{"cp lab.yaml /etc/officina/lab.yaml", true, docscommands.InteractiveNone},
		{"echo ok > /etc/officina/marker", true, docscommands.InteractiveNone},
		{"apt-get install -y curl", true, docscommands.InteractiveNone},
		{"git push origin feature/x", true, docscommands.InteractiveNone},
		{"echo ok > out.txt", false, docscommands.InteractiveNone},
		{"sha256sum -c MANIFEST.sha256", false, docscommands.InteractiveNone},
		{"openssl x509 -in ca.pem -noout -subject", false, docscommands.InteractiveNone},
		{"curl -sS https://example.org", false, docscommands.InteractiveNone},
	}
	for _, c := range cases {
		d, i := docscommands.Required(c.command)
		if d != c.destructive || i != c.interactive {
			t.Errorf("%q: got destructive=%v interactive=%q, want %v %q", c.command, d, i, c.destructive, c.interactive)
		}
	}
}

func TestEntryWeakerThanRule(t *testing.T) {
	cases := []struct {
		name, command, interactive string
		destructive                bool
		reason                     string
	}{
		{"apply-not-destructive", "officina-bootloader apply", "browser", false, "destructive"},
		{"keygen-not-destructive", "ssh-keygen -t ed25519 -f lab_key", "none", false, "destructive"},
		{"break-glass-not-pty", "officina-bootloader break-glass harbor", "none", true, "interactive"},
		{"login-only-pty", "officina-bootloader login", "pty", false, "interactive"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "docs/guide.md", page(c.command))
			writeFile(t, root, "docs-commands.yaml", registry(entry(c.command, "docs/guide.md", "conf.operator-auth", "command", c.interactive, c.destructive, nil)))
			f := verify(t, root)
			if len(f) != 1 || !strings.Contains(f[0].Reason, c.reason) {
				t.Fatalf("findings: got %v, want one about %s", f, c.reason)
			}
		})
	}
	t.Run("stronger-than-rule-passes", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "docs/guide.md", page("sha256sum -c MANIFEST.sha256"))
		writeFile(t, root, "docs-commands.yaml", registry(entry("sha256sum -c MANIFEST.sha256", "docs/guide.md", "conf.destroy-guard", "command", "pty", true, nil)))
		if f := verify(t, root); len(f) != 0 {
			t.Fatalf("findings: %v", f)
		}
	})
}

// A deployer command needs no browser sign-in when the runner's sign-in
// helper completes its device sign-in (a token precondition no longer
// counts: the deployer accepts no token).
func TestTokenPreconditionAvoidsBrowser(t *testing.T) {
	withToken := func(e string) string {
		return strings.Replace(e, "    preconditions: []\n", "    preconditions: [the runner's sign-in helper completes the device sign-in as a smoke user]\n", 1)
	}
	t.Run("deployer-command-with-sign-in-helper-passes", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "docs/guide.md", page("officina-bootloader versions"))
		writeFile(t, root, "docs-commands.yaml", registry(withToken(entry("officina-bootloader versions", "docs/guide.md", "conf.operator-auth", "command", "none", false, nil))))
		if f := verify(t, root); len(f) != 0 {
			t.Fatalf("findings: %v", f)
		}
	})
	t.Run("deployer-command-without-token-needs-browser", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "docs/guide.md", page("officina-bootloader versions"))
		writeFile(t, root, "docs-commands.yaml", registry(entry("officina-bootloader versions", "docs/guide.md", "conf.operator-auth", "command", "none", false, nil)))
		if f := verify(t, root); len(f) != 1 || !strings.Contains(f[0].Reason, "interactive") {
			t.Fatalf("findings: got %v, want one about interactive", f)
		}
	})
	t.Run("login-still-needs-browser", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "docs/guide.md", page("officina-bootloader login"))
		writeFile(t, root, "docs-commands.yaml", registry(withToken(entry("officina-bootloader login", "docs/guide.md", "conf.operator-auth", "command", "none", false, nil))))
		if f := verify(t, root); len(f) != 1 || !strings.Contains(f[0].Reason, "interactive") {
			t.Fatalf("findings: got %v, want one about interactive", f)
		}
	})
}

func TestNestedMoreInteractiveThanOuter(t *testing.T) {
	root := t.TempDir()
	outer := `curl -H "Authorization: Bearer $(officina-bootloader login --print-token)" https://example.org`
	writeFile(t, root, "docs/guide.md", page(outer))
	writeFile(t, root, "docs-commands.yaml", registry(
		entry(outer, "docs/guide.md", "conf.operator-auth", "command", "none", false, nil),
		entry("officina-bootloader login --print-token", "docs/guide.md", "conf.operator-auth", "command", "browser", false, nil),
	))
	f := verify(t, root)
	if len(f) != 1 || !strings.Contains(f[0].Reason, "interactive") || !strings.Contains(f[0].Command, "curl") {
		t.Fatalf("findings: got %v, want one about the outer entry's interactive value", f)
	}
}

func TestRegistryEntryErrors(t *testing.T) {
	const cmd = "sha256sum -c MANIFEST.sha256"
	full := entry(cmd, "docs/guide.md", "conf.destroy-guard", "command", "none", false, nil)
	cases := map[string]struct {
		registry string
		reason   string
	}{
		"missing-field": {
			registry: registry(strings.Replace(full, "    interactive: none\n", "", 1)),
			reason:   "interactive",
		},
		"page-outside-repository": {
			registry: registry(full, entry("ls", "../outside.md", "conf.destroy-guard", "command", "none", false, nil)),
			reason:   "outside the repository",
		},
		"bad-kind": {
			registry: registry(strings.Replace(full, "kind: command", "kind: script", 1)),
			reason:   "kind",
		},
		"bad-interactive": {
			registry: registry(strings.Replace(full, "interactive: none", "interactive: maybe", 1)),
			reason:   "interactive",
		},
		"unknown-field": {
			registry: registry(full + "    owner: someone\n"),
			reason:   "owner",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "docs/guide.md", page(cmd))
			writeFile(t, root, "docs-commands.yaml", c.registry)
			f := verify(t, root)
			found := false
			for _, x := range f {
				if strings.Contains(x.Reason, c.reason) {
					found = true
				}
			}
			if !found {
				t.Fatalf("findings: got %v, want one naming %q", f, c.reason)
			}
		})
	}
}

func TestReadmeAndNestedPagesAreScanned(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "README.md", page("make lint"))
	writeFile(t, root, "docs/guides/deep/page.md", page("sha256sum -c MANIFEST.sha256"))
	writeFile(t, root, "notes/other.md", page("not-scanned --ever"))
	writeFile(t, root, "docs-commands.yaml", registry())
	f := verify(t, root)
	var cmds []string
	for _, x := range f {
		cmds = append(cmds, x.Page+" "+x.Command)
	}
	sort.Strings(cmds)
	want := []string{"README.md make lint", "docs/guides/deep/page.md sha256sum -c MANIFEST.sha256"}
	if !reflect.DeepEqual(cmds, want) {
		t.Fatalf("unregistered commands: got %q, want %q", cmds, want)
	}
}

func TestMarkers(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "x/signoff_test.go", "package x\n\n"+marker("ci.signoff", "git commit -s")+"\n")
	writeFile(t, root, "y/lint_test.go", "package y\n\n\t"+marker("ci.lint", "make lint")+"\n")
	writeFile(t, root, "y/lint.go", "package y\n\n"+marker("ci.lint", "make other")+"\n")
	writeFile(t, root, "z/testdata/fixture_test.go", "package z\n\n"+marker("ci.spdx", "make spdx")+"\n")
	m, err := docscommands.Markers(root)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"ci.signoff": {"git commit -s"}, "ci.lint": {"make lint"}}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("markers: got %v, want %v", m, want)
	}
}

func TestRegisteredCheck(t *testing.T) {
	c, ok := checks.Default.Lookup(docscommands.Name)
	if !ok {
		t.Fatal("ci.docs-commands is not registered")
	}
	if c.Suite != checks.SuiteOffline {
		t.Fatalf("suite: %s", c.Suite)
	}

	root := t.TempDir()
	writeFile(t, root, "README.md", page("sha256sum -c MANIFEST.sha256"))
	writeFile(t, root, docscommands.RegistryPath, registry(entry("sha256sum -c MANIFEST.sha256", "README.md", "conf.destroy-guard", "command", "none", false, nil)))
	r := checks.Execute(context.Background(), c, &checks.Env{RepoRoot: root})
	if r.Verdict != checks.Pass {
		t.Fatalf("registered docs: verdict %s %v", r.Verdict, r.Observations)
	}

	writeFile(t, root, "docs/guide.md", page("curl -sS https://example.org"))
	r = checks.Execute(context.Background(), c, &checks.Env{RepoRoot: root})
	if r.Verdict != checks.Fail {
		t.Fatalf("unregistered command: verdict %s", r.Verdict)
	}
	if !strings.Contains(strings.Join(r.Observations, "\n"), "curl") {
		t.Errorf("observations do not name the command: %v", r.Observations)
	}
}

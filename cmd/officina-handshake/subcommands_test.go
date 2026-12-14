// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
)

// spy replaces a wired subcommand and records how it was called.
type spy struct {
	called int
	flags  sharedFlags
	args   []string
}

func spyOn(t *testing.T, name string) *spy {
	t.Helper()
	orig, ok := jobs[name]
	if !ok || orig == nil {
		t.Fatalf("subcommand %s is not wired", name)
	}
	s := &spy{}
	jobs[name] = func(_ context.Context, f sharedFlags, args []string, _ io.Writer) (*summary.Summary, error) {
		s.called++
		s.flags, s.args = f, args
		out := &summary.Summary{}
		out.Add(summary.Client, "officina/argocd", summary.Created)
		out.Add(summary.Group, "/officina-admin", summary.Created)
		out.Add(summary.Secret, "kv/officina/sso/argocd", summary.Updated)
		return out, nil
	}
	t.Cleanup(func() { jobs[name] = orig })
	return s
}

var shared = []string{"--openbao-addr", "https://bao.lab1.example.org", "--zone", "lab1.example.org"}

func runSubcommand(t *testing.T, name string, extra ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), append(append([]string{name}, shared...), extra...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func requireDispatched(t *testing.T, name string, extra ...string) *spy {
	t.Helper()
	s := spyOn(t, name)
	code, out, errOut := runSubcommand(t, name, extra...)
	want := "changes: 3\n  created client officina/argocd\n  created group /officina-admin\n  updated secret kv/officina/sso/argocd\n"
	if code != 0 || out != want {
		t.Fatalf("%s: exit %d, stdout %q, stderr %s", name, code, out, errOut)
	}
	if s.called != 1 || s.flags.openbaoAddr != "https://bao.lab1.example.org" || s.flags.zone != "lab1.example.org" {
		t.Fatalf("%s: called %d with flags %+v", name, s.called, s.flags)
	}
	return s
}

func TestSubcommandSSO(t *testing.T)               { requireDispatched(t, "sso") }
func TestSubcommandHarbor(t *testing.T)            { requireDispatched(t, "harbor") }
func TestSubcommandRotateHarborAdmin(t *testing.T) { requireDispatched(t, "rotate-harbor-admin") }
func TestSubcommandRotateKeycloakBreakGlass(t *testing.T) {
	requireDispatched(t, "rotate-keycloak-break-glass")
}
func TestSubcommandRotateRobots(t *testing.T) { requireDispatched(t, "rotate-robots") }
func TestSubcommandRGW(t *testing.T)          { requireDispatched(t, "rgw") }

// The handshake's role in the secret store may not configure its sign-on,
// so the handshake has no subcommand that tries.
func TestNoSubcommandConfiguresTheSecretStore(t *testing.T) {
	code, out, errOut := runSubcommand(t, "openbao")
	if code != 2 || out != "" || !strings.Contains(errOut, `unknown command "openbao"`) {
		t.Errorf("openbao: exit %d, stdout %q, stderr %q; want an unknown command", code, out, errOut)
	}
}

func TestSubcommandBreakGlassIssue(t *testing.T) {
	for _, account := range []string{"harbor", "keycloak"} {
		if s := requireDispatched(t, "break-glass-issue", "--account", account); s.flags.account != account {
			t.Errorf("account %q, want %q", s.flags.account, account)
		}
	}
	s := spyOn(t, "break-glass-issue")
	for _, bad := range [][]string{{"--account", "argocd"}, {}} {
		if code, _, _ := runSubcommand(t, "break-glass-issue", bad...); code != 2 {
			t.Errorf("break-glass-issue %v: exit %d, want 2", bad, code)
		}
	}
	if s.called != 0 {
		t.Error("an invalid account reached the job")
	}
}

func TestSubcommandRotateSecrets(t *testing.T) {
	for _, scope := range []string{"due", "overdue", "all"} {
		if s := requireDispatched(t, "rotate-secrets", "--scope", scope, "--max-age-days", "45"); s.flags.scope != scope || s.flags.maxAgeDays != 45 {
			t.Errorf("scope %q max age %d", s.flags.scope, s.flags.maxAgeDays)
		}
	}
	s := spyOn(t, "rotate-secrets")
	if code, _, _ := runSubcommand(t, "rotate-secrets", "--scope", "sometimes"); code != 2 {
		t.Errorf("rotate-secrets --scope sometimes: exit %d, want 2", code)
	}
	if s.called != 0 {
		t.Error("an invalid scope reached the job")
	}
}

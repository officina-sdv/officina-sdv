// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
)

type result struct {
	code     int
	stdout   string
	stderr   string
	verified int
}

// invoke runs the command line with a stubbed self-identity check.
func invoke(t *testing.T, verifyErr error, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	calls := 0
	d := deps{
		stdout: &out,
		stderr: &errOut,
		verify: func(context.Context) (buildinfo.Identity, error) {
			calls++
			return buildinfo.Identity{}, verifyErr
		},
	}
	code := run(args, d)
	return result{code: code, stdout: out.String(), stderr: errOut.String(), verified: calls}
}

var commands = [][]string{
	{"plan"},
	{"apply"},
	{"destroy", "--confirm-lab", "lab1", "--export-to", "/export"},
	{"versions"},
	{"smoke"},
	{"recover-unseal-key"},
	{"break-glass", "harbor"},
	{"break-glass", "keycloak"},
	{"alerts", "list"},
	{"alerts", "ack", "01JBQ5X0000000000000000000"},
	{"login"},
}

func TestEveryCommandExists(t *testing.T) {
	for _, c := range commands {
		t.Run(strings.Join(c, " "), func(t *testing.T) {
			r := invoke(t, nil, append(c, "--operator", "jdoe")...)
			if r.verified != 1 {
				t.Fatalf("self-identity verified %d times, want 1", r.verified)
			}
			_, sub := implemented[strings.Join(c[:min(2, len(c))], " ")]
			if _, ok := implemented[c[0]]; (ok && (len(c) == 1 || strings.HasPrefix(c[1], "-"))) || (sub && len(c) >= 2) {
				// An implemented command runs past the self-identity check;
				// its own tests cover the rest.
				if strings.Contains(r.stderr, "not implemented") {
					t.Fatalf("implemented command says not implemented: %q", r.stderr)
				}
				return
			}
			if r.code != exitInternal {
				t.Fatalf("exit: got %d, want %d (not implemented); stderr %q", r.code, exitInternal, r.stderr)
			}
			if !strings.Contains(r.stderr, "not implemented") {
				t.Fatalf("stderr %q does not say not implemented", r.stderr)
			}
		})
	}
}

func TestUnknownCommandAndFlag(t *testing.T) {
	if r := invoke(t, nil, "frobnicate"); r.code != exitConfig {
		t.Errorf("unknown command: exit %d, want %d", r.code, exitConfig)
	}
	// The self-identity check comes first, then the flag check (cli.md).
	if r := invoke(t, nil, "plan", "--no-such-flag"); r.code != exitConfig || r.verified != 1 {
		t.Errorf("unknown flag: exit %d (verified %d), want %d after the self-identity check", r.code, r.verified, exitConfig)
	}
	if r := invoke(t, nil, "alerts", "ack"); r.code != exitConfig {
		t.Errorf("alerts ack without id: exit %d, want %d", r.code, exitConfig)
	}
}

func TestHelpNeedsNoVerification(t *testing.T) {
	// Every form of a help request; it is the only exemption from the
	// self-identity check.
	for _, args := range [][]string{{"--help"}, {"plan", "--help"}, {}, {"-h"}, {"help"}, {"help", "plan"}, {"destroy", "-h"}, {"alerts", "ack", "--help"}} {
		r := invoke(t, &buildinfo.Error{Cause: buildinfo.CauseMissingReference}, args...)
		if r.code != exitOK || r.verified != 0 {
			t.Errorf("%v: exit %d, verified %d; want 0 and no verification", args, r.code, r.verified)
		}
		if !strings.Contains(r.stdout, "officina-bootloader") {
			t.Errorf("%v: help text missing: %q", args, r.stdout)
		}
	}
}

func TestSelfIdentityFailureExits8(t *testing.T) {
	r := invoke(t, &buildinfo.Error{Cause: buildinfo.CauseNotByDigest, Detail: "registry.example.org/x:latest"}, "plan", "--operator", "jdoe")
	if r.code != exitArtefact {
		t.Fatalf("exit: got %d, want %d", r.code, exitArtefact)
	}
	if !strings.Contains(r.stderr, string(buildinfo.CauseNotByDigest)) {
		t.Fatalf("stderr %q does not name the cause", r.stderr)
	}
	r = invoke(t, context.DeadlineExceeded, "plan", "--operator", "jdoe")
	if r.code != exitArtefact {
		t.Fatalf("other verification error: exit %d, want %d", r.code, exitArtefact)
	}
}

func TestGlobalFlags(t *testing.T) {
	cfg, err := newRootCommand(deps{}).PersistentFlags().GetString("config")
	if err != nil || cfg != "/etc/officina/lab.yaml" {
		t.Fatalf("--config default: got %q, %v", cfg, err)
	}
	for _, args := range [][]string{
		{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--operator", "jdoe", "--config", "/etc/officina/other.yaml"},
		{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--operator", "jdoe", "--log-level", "debug"},
		{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--operator", "jdoe", "--log-level", "info"},
		{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--operator", "jdoe", "--output", "text"},
	} {
		// Accepted flags reach the lab configuration (absent here).
		if r := invoke(t, nil, args...); r.code != exitConfig || !strings.Contains(r.stderr, "configuration file") {
			t.Errorf("%v: exit %d, stderr %q", args, r.code, r.stderr)
		}
	}
	bad := map[string][]string{
		"--output":    {"plan", "--operator", "jdoe", "--output", "yaml"},
		"--log-level": {"plan", "--operator", "jdoe", "--log-level", "trace"},
	}
	for flag, args := range bad {
		r := invoke(t, nil, args...)
		if r.code != exitConfig || r.verified != 1 || !strings.Contains(r.stderr, flag) {
			t.Errorf("%v: exit %d, verified %d, stderr %q; want %d naming %s after the self-identity check", args, r.code, r.verified, r.stderr, exitConfig, flag)
		}
	}
}

func TestJSONOutputGoesToStdout(t *testing.T) {
	// Without a lab configuration the command stops with exit 2.
	r := invoke(t, nil, "destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--operator", "jdoe", "--output", "json")
	if r.code != exitConfig {
		t.Fatalf("exit %d", r.code)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatalf("stdout is not one JSON document: %v: %q", err, r.stdout)
	}
	if doc["error"] != "invalid-configuration" || doc["command"] != "destroy" {
		t.Fatalf("JSON document: %v", doc)
	}
	if !strings.Contains(r.stderr, "configuration file") {
		t.Fatalf("log line not on stderr: %q", r.stderr)
	}
	// Text output writes nothing on stdout for an error.
	if r := invoke(t, nil, "destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--operator", "jdoe"); r.stdout != "" {
		t.Fatalf("text mode wrote to stdout: %q", r.stdout)
	}
	// Flag errors are JSON documents too.
	r = invoke(t, nil, "plan", "--output", "json", "--reason", "identity provider is down")
	if r.code != exitConfig {
		t.Fatalf("exit %d", r.code)
	}
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil || doc["error"] != "invalid-flags" {
		t.Fatalf("flag error document: %q (%v)", r.stdout, err)
	}
}

func TestOperatorRequiredWhileUnverified(t *testing.T) {
	e := newLabEnv(t, "fresh", true)
	r := e.run("destroy", "--confirm-lab", "lab1", "--export-to", "/export")
	if r.code != exitConfig || !strings.Contains(r.stderr, "--operator") {
		t.Fatalf("exit %d, stderr %q; want %d naming --operator", r.code, r.stderr, exitConfig)
	}
	// login signs in with the identity provider; it takes no declared operator.
	if r := invoke(t, nil, "login"); strings.Contains(r.stderr, "--operator") {
		t.Fatalf("login: exit %d asks for --operator: %q", r.code, r.stderr)
	}
}

func TestUnverifiedIdentityFlags(t *testing.T) {
	longReason := strings.Repeat("x", 501)
	cases := []struct {
		args []string
		flag string
	}{
		{[]string{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--unverified-identity", "--reason", "identity provider is down"}, "--operator"},
		{[]string{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--unverified-identity", "--operator", "jdoe"}, "--reason"},
		{[]string{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--unverified-identity", "--operator", "jdoe", "--reason", "too short"}, "--reason"},
		{[]string{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--unverified-identity", "--operator", "jdoe", "--reason", longReason}, "--reason"},
		{[]string{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--operator", "jdoe", "--reason", "identity provider is down"}, "--reason"},
	}
	for _, c := range cases {
		r := invoke(t, nil, c.args...)
		if r.code != exitConfig {
			t.Errorf("%v: exit %d, want %d", c.args, r.code, exitConfig)
		}
		if r.verified != 1 {
			t.Errorf("%v: verified %d times, want once, before the flag check", c.args, r.verified)
		}
		if !strings.Contains(r.stderr, c.flag) {
			t.Errorf("%v: stderr %q does not name %s", c.args, r.stderr, c.flag)
		}
	}
	ok := []string{"destroy", "--confirm-lab", "lab1", "--export-to", "/export", "--unverified-identity", "--operator", "jdoe", "--reason", strings.Repeat("y", 10)}
	// Valid flags pass the flag check and reach the configuration.
	if r := invoke(t, nil, ok...); r.code != exitConfig || !strings.Contains(r.stderr, "configuration file") {
		t.Errorf("valid unverified-identity flags: exit %d, stderr %q", r.code, r.stderr)
	}
	ok[len(ok)-1] = strings.Repeat("y", 500)
	if r := invoke(t, nil, ok...); r.code != exitConfig || !strings.Contains(r.stderr, "configuration file") {
		t.Errorf("500-character reason: exit %d, stderr %q", r.code, r.stderr)
	}
}

func TestDestroyFlags(t *testing.T) {
	base := []string{"destroy", "--operator", "jdoe", "--confirm-lab", "lab1"}
	cases := []struct {
		name string
		args []string
		code int
		flag string
	}{
		{"no export target", []string{"destroy", "--operator", "jdoe", "--confirm-lab", "lab1"}, exitDestroyRefused, "--export-to"},
		{"no confirmation", []string{"destroy", "--operator", "jdoe", "--export-to", "/export"}, exitDestroyRefused, "--confirm-lab"},
		{"s3 without credentials", append(append([]string{}, base...), "--export-to", "s3://bucket/prefix"), exitConfig, "--export-credentials"},
		{"credentials for a directory", append(append([]string{}, base...), "--export-to", "/export", "--export-credentials", "/run/secrets/officina/export"), exitConfig, "--export-credentials"},
		{"credentials outside the secrets mount", append(append([]string{}, base...), "--export-to", "s3://bucket/prefix", "--export-credentials", "/tmp/creds"), exitConfig, "--export-credentials"},
		{"credentials in a subdirectory", append(append([]string{}, base...), "--export-to", "s3://bucket/prefix", "--export-credentials", "/run/secrets/officina/a/b"), exitConfig, "--export-credentials"},
		// Valid flags reach the lab configuration (absent here).
		{"s3 with credentials", append(append([]string{}, base...), "--export-to", "s3://bucket/prefix", "--export-credentials", "/run/secrets/officina/export"), exitConfig, "configuration file"},
		{"directory", append(append([]string{}, base...), "--export-to", "/export"), exitConfig, "configuration file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := invoke(t, nil, c.args...)
			if r.code != c.code {
				t.Fatalf("exit %d, want %d; stderr %q", r.code, c.code, r.stderr)
			}
			if c.flag != "" {
				if !strings.Contains(r.stderr, c.flag) {
					t.Fatalf("stderr %q does not name %s", r.stderr, c.flag)
				}
				if r.verified != 1 {
					t.Fatalf("verified %d times, want once, before the flag check", r.verified)
				}
			}
		})
	}
}

func TestExitCodes(t *testing.T) {
	want := map[string]int{
		"ok": 0, "internal": 1, "config": 2, "environment": 3, "destroy-refused": 4,
		"smoke-or-deviation": 5, "evidence-not-stored": 6, "locked": 7, "artefact": 8, "not-authorised": 9,
	}
	got := map[string]int{
		"ok": exitOK, "internal": exitInternal, "config": exitConfig, "environment": exitEnvironment,
		"destroy-refused": exitDestroyRefused, "smoke-or-deviation": exitSmokeOrDeviation,
		"evidence-not-stored": exitEvidenceNotStored, "locked": exitLocked, "artefact": exitArtefact,
		"not-authorised": exitNotAuthorised,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %d, want %d", k, got[k], v)
		}
		if exitMeaning(v) == "" {
			t.Errorf("exit %d has no meaning", v)
		}
	}
	if exitMeaning(42) != "" {
		t.Error("unknown exit code has a meaning")
	}
}

func TestDefaultDeps(t *testing.T) {
	d := defaultDeps()
	if d.stdout == nil || d.stderr == nil || d.verify == nil {
		t.Fatal("default dependencies incomplete")
	}
	t.Setenv(buildinfo.EnvImage, "")
	if _, err := d.verify(context.Background()); err == nil {
		t.Fatal("verification without a reference passed")
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

const (
	testdata = "../../../conformance/testdata/config"
	// builtFrom stands for the commit the deployer image was built from.
	builtFrom = "0123456789abcdef0123456789abcdef01234567"
)

var defaults = config.Defaults{GitRevision: builtFrom}

type expectedCase struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
	Exit   int    `json:"exit"`
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// scalars returns every string scalar of a YAML document.
func scalars(t *testing.T, data []byte) []string {
	t.Helper()
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case string:
			out = append(out, x)
		}
	}
	walk(doc)
	return out
}

func TestInvalidConfigurations(t *testing.T) {
	var exp struct {
		Cases map[string]expectedCase `json:"cases"`
	}
	if err := yaml.Unmarshal(readFile(t, filepath.Join(testdata, "invalid", "expected.yaml")), &exp); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(testdata, "invalid", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".yaml")
		if name == "expected" {
			continue
		}
		c, ok := exp.Cases[name]
		if !ok {
			t.Errorf("%s has no expected result", name)
			continue
		}
		seen++
		t.Run(name, func(t *testing.T) {
			data := readFile(t, f)
			cfg, err := config.Load(data, defaults)
			if err == nil {
				t.Fatalf("accepted: %+v", cfg)
			}
			var ve *config.ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("error is not a validation error: %v", err)
			}
			if ve.ExitCode() != c.Exit {
				t.Errorf("exit %d, want %d", ve.ExitCode(), c.Exit)
			}
			if len(ve.Errors) != 1 {
				t.Fatalf("want exactly one field error, got %+v", ve.Errors)
			}
			fe := ve.Errors[0]
			if fe.Field != c.Field {
				t.Errorf("field %q, want %q", fe.Field, c.Field)
			}
			if !strings.Contains(fe.Reason, c.Reason) {
				t.Errorf("reason %q does not contain %q", fe.Reason, c.Reason)
			}
			msg := err.Error()
			if !strings.Contains(msg, c.Field) || !strings.Contains(msg, c.Reason) {
				t.Errorf("message %q does not name the field and the reason", msg)
			}
			// No error may contain file content.
			for _, s := range scalars(t, data) {
				if len(s) < 4 || strings.Contains(c.Field, s) || strings.Contains(c.Reason, s) {
					continue
				}
				if strings.Contains(msg, s) {
					t.Errorf("message %q contains the configuration value %q", msg, s)
				}
			}
			for _, marker := range []string{"-----BEGIN", "bm90IGEgcmVhbCBrZXk=", "not-a-real-password"} {
				if strings.Contains(msg, marker) {
					t.Errorf("message contains secret content %q", marker)
				}
			}
		})
	}
	if seen != len(exp.Cases) {
		t.Errorf("%d fixtures for %d expected cases", seen, len(exp.Cases))
	}
}

func TestDefaults(t *testing.T) {
	cfg, err := config.Load(readFile(t, filepath.Join(testdata, "valid", "lab.yaml")), defaults)
	if err != nil {
		t.Fatalf("valid configuration refused: %v", err)
	}
	if cfg.Lab.Name != "lab1" || cfg.Lab.DNSZone != "lab1.example.org" || cfg.Ingress.Address != "192.0.2.10" {
		t.Errorf("lab: %+v %+v", cfg.Lab, cfg.Ingress)
	}
	if len(cfg.Servers) != 3 {
		t.Fatalf("servers: %+v", cfg.Servers)
	}
	for _, s := range cfg.Servers {
		if s.Pool != "platform" {
			t.Errorf("%s: pool %q, want the default platform", s.Hostname, s.Pool)
		}
		if !s.ControlPlane {
			t.Errorf("%s: controlPlane false, want the default true for the first three servers", s.Hostname)
		}
	}
	if cfg.Evidence.RetentionDays != 1095 {
		t.Errorf("evidence.retentionDays %d, want 1095", cfg.Evidence.RetentionDays)
	}
	if cfg.Secrets.MaxAgeDays != 30 {
		t.Errorf("secrets.maxAgeDays %d, want 30", cfg.Secrets.MaxAgeDays)
	}
	if cfg.Git.URL != config.DefaultGitURL || config.DefaultGitURL != "https://github.com/officina-sdv/officina-sdv.git" {
		t.Errorf("git.url %q (default %q)", cfg.Git.URL, config.DefaultGitURL)
	}
	if cfg.Git.Revision != builtFrom {
		t.Errorf("git.revision %q, want the build commit %q", cfg.Git.Revision, builtFrom)
	}
	if cfg.CertificateAuthority.Certificate != "/etc/officina/ca.crt" ||
		cfg.CertificateAuthority.PrivateKey.Path != "/run/secrets/officina/ca.key" ||
		cfg.Access.SSHPrivateKey.Path != "/run/secrets/officina/ssh_ed25519" ||
		cfg.Access.User != "officina" || cfg.Access.KnownHosts != "/etc/officina/known_hosts" ||
		cfg.Administrator.Email != "admin@example.org" {
		t.Errorf("fields not read: %+v", cfg)
	}
}

func TestDefaultsOfLaterServersAndExplicitValues(t *testing.T) {
	const lab = `apiVersion: bootloader.officina-sdv.github.io/v1alpha1
kind: LabConfig
lab: {name: lab1, dnsZone: lab1.example.org}
ingress: {address: 192.0.2.10}
servers:
  - {hostname: node1, address: 192.0.2.11}
  - {hostname: node2, address: 192.0.2.12}
  - {hostname: node3, address: 192.0.2.13}
  - {hostname: node4, address: 192.0.2.14, pool: build}
  - {hostname: node5, address: 192.0.2.15, controlPlane: true}
certificateAuthority:
  certificate: /etc/officina/ca.crt
  privateKey: {path: /run/secrets/officina/ca.key}
administrator: {email: admin@example.org, name: Lab Administrator}
access:
  user: officina
  sshPrivateKey: {path: /run/secrets/officina/ssh_ed25519}
  knownHosts: /etc/officina/known_hosts
git:
  url: https://git.example.org/officina-sdv.git
  revision: 89abcdef0123456789abcdef0123456789abcdef
evidence: {retentionDays: 30}
secrets: {maxAgeDays: 7}
`
	cfg, err := config.Load([]byte(lab), defaults)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		pool string
		cp   bool
	}{{"platform", true}, {"platform", true}, {"platform", true}, {"build", false}, {"platform", true}}
	for i, w := range want {
		s := cfg.Servers[i]
		if s.Pool != w.pool || s.ControlPlane != w.cp {
			t.Errorf("servers[%d]: pool %q controlPlane %v, want %q %v", i, s.Pool, s.ControlPlane, w.pool, w.cp)
		}
	}
	if cfg.Git.URL != "https://git.example.org/officina-sdv.git" || cfg.Git.Revision != "89abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("git: %+v", cfg.Git)
	}
	if cfg.Evidence.RetentionDays != 30 || cfg.Secrets.MaxAgeDays != 7 || cfg.Administrator.Name != "Lab Administrator" {
		t.Errorf("explicit values replaced: %+v %+v %+v", cfg.Evidence, cfg.Secrets, cfg.Administrator)
	}
}

func TestLoadFile(t *testing.T) {
	cfg, err := config.LoadFile(filepath.Join(testdata, "valid", "lab.yaml"), defaults)
	if err != nil || cfg.Lab.Name != "lab1" {
		t.Fatalf("LoadFile: %v %+v", err, cfg)
	}
	_, err = config.LoadFile(filepath.Join(t.TempDir(), "missing.yaml"), defaults)
	var ve *config.ValidationError
	if !errors.As(err, &ve) || ve.ExitCode() != 2 {
		t.Fatalf("missing file: %v", err)
	}
	if !strings.Contains(err.Error(), "missing.yaml") {
		t.Errorf("missing file not named: %v", err)
	}
	// Not YAML at all: the error names no content.
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("lab: [unclosed-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = config.LoadFile(bad, defaults)
	if !errors.As(err, &ve) || ve.ExitCode() != 2 {
		t.Fatalf("malformed file: %v", err)
	}
	if strings.Contains(err.Error(), "unclosed-secret-value") {
		t.Errorf("malformed file error contains content: %v", err)
	}
}

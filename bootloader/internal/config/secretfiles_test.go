// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/conformance/testdata/secrets"
)

// secretRoot lays out the files of the valid lab configuration below a
// temporary root directory, which stands for the container's file system.
type secretRoot struct {
	root string
	fx   *secrets.Fixtures
	cfg  *config.Config
}

func copyFile(t *testing.T, from, to string, mode os.FileMode) {
	t.Helper()
	data := readFile(t, from)
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(to, mode); err != nil {
		t.Fatal(err)
	}
}

func newSecretRoot(t *testing.T) *secretRoot {
	t.Helper()
	fx, err := secrets.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	copyFile(t, fx.CACert, filepath.Join(root, "etc/officina/ca.crt"), 0o644)
	copyFile(t, fx.CAKey, filepath.Join(root, "run/secrets/officina/ca.key"), 0o600)
	copyFile(t, fx.SSHKey, filepath.Join(root, "run/secrets/officina/ssh_ed25519"), 0o600)
	if err := os.WriteFile(filepath.Join(root, "etc/officina/known_hosts"), []byte("192.0.2.11 "+fx.SSHPublicKey), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(readFile(t, filepath.Join(testdata, "valid", "lab.yaml")), defaults)
	if err != nil {
		t.Fatal(err)
	}
	return &secretRoot{root: root, fx: fx, cfg: cfg}
}

func (s *secretRoot) path(p string) string { return filepath.Join(s.root, p) }

func publicKeyFingerprint(t *testing.T, certPath string) string {
	t.Helper()
	block, _ := pem.Decode(readFile(t, certPath))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestSecretFilesValid(t *testing.T) {
	s := newSecretRoot(t)
	rep, err := config.CheckSecretFiles(s.cfg, s.root)
	if err != nil {
		t.Fatalf("valid secret files refused: %v", err)
	}
	want := map[string]string{
		"certificateAuthority.privateKey": "/run/secrets/officina/ca.key",
		"access.sshPrivateKey":            "/run/secrets/officina/ssh_ed25519",
	}
	if len(rep.Files) != len(want) {
		t.Fatalf("files: %+v", rep.Files)
	}
	for _, f := range rep.Files {
		if want[f.Field] != f.Path {
			t.Errorf("recorded %s = %q, want %q", f.Field, f.Path, want[f.Field])
		}
	}
	if fp := publicKeyFingerprint(t, s.fx.CACert); rep.CAPublicKeySHA256 != fp {
		t.Errorf("CA public key fingerprint %q, want %q", rep.CAPublicKeySHA256, fp)
	}
	// Only the path and the public key fingerprint are recorded.
	dump := fmt.Sprintf("%+v", rep)
	for _, p := range []string{s.fx.CAKey, s.fx.SSHKey} {
		data := string(readFile(t, p))
		for line := range strings.Lines(data) {
			line = strings.TrimSpace(line)
			if len(line) > 16 && !strings.HasPrefix(line, "-----") && strings.Contains(dump, line) {
				t.Errorf("report holds key material: %q", line)
			}
		}
	}
	if strings.Contains(dump, "PRIVATE KEY") {
		t.Errorf("report holds a key block: %s", dump)
	}
}

func TestSecretFilesRefused(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, s *secretRoot)
		field  string
		reason string
	}{
		{"missing CA key", func(t *testing.T, s *secretRoot) {
			if err := os.Remove(s.path("run/secrets/officina/ca.key")); err != nil {
				t.Fatal(err)
			}
		}, "certificateAuthority.privateKey.path", "does not exist"},
		{"SSH key is a directory", func(t *testing.T, s *secretRoot) {
			p := s.path("run/secrets/officina/ssh_ed25519")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		}, "access.sshPrivateKey.path", "is not a regular file"},
		{"SSH key is a symbolic link", func(t *testing.T, s *secretRoot) {
			p := s.path("run/secrets/officina/ssh_ed25519")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(s.fx.SSHKey, p); err != nil {
				t.Fatal(err)
			}
		}, "access.sshPrivateKey.path", "is not a regular file"},
		{"CA key mode too wide", func(t *testing.T, s *secretRoot) {
			copyFile(t, s.fx.WideModeKey, s.path("run/secrets/officina/ca.key"), 0o644)
		}, "certificateAuthority.privateKey.path", "mode must be 0600 or narrower"},
		{"SSH key group-readable", func(t *testing.T, s *secretRoot) {
			if err := os.Chmod(s.path("run/secrets/officina/ssh_ed25519"), 0o640); err != nil {
				t.Fatal(err)
			}
		}, "access.sshPrivateKey.path", "mode must be 0600 or narrower"},
		{"CA key not readable", func(t *testing.T, s *secretRoot) {
			if os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			if err := os.Chmod(s.path("run/secrets/officina/ca.key"), 0o000); err != nil {
				t.Fatal(err)
			}
		}, "certificateAuthority.privateKey.path", "is not readable"},
		{"CA key does not match the certificate", func(t *testing.T, s *secretRoot) {
			copyFile(t, s.fx.MismatchedCAKey, s.path("run/secrets/officina/ca.key"), 0o600)
		}, "certificateAuthority.privateKey", "does not match the CA certificate's public key"},
		{"CA certificate missing", func(t *testing.T, s *secretRoot) {
			if err := os.Remove(s.path("etc/officina/ca.crt")); err != nil {
				t.Fatal(err)
			}
		}, "certificateAuthority.certificate", "does not exist"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newSecretRoot(t)
			c.mutate(t, s)
			_, err := config.CheckSecretFiles(s.cfg, s.root)
			var ve *config.ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("want a validation error, got %v", err)
			}
			if ve.ExitCode() != 2 {
				t.Errorf("exit %d, want 2", ve.ExitCode())
			}
			for _, fe := range ve.Errors {
				if fe.Field == c.field && strings.Contains(fe.Reason, c.reason) {
					return
				}
			}
			t.Errorf("want %s: %s, got %+v", c.field, c.reason, ve.Errors)
		})
	}
}

// Secret contents never appear in errors, also when the file is not a key.
func TestSecretFilesNeverPrintContent(t *testing.T) {
	s := newSecretRoot(t)
	copyFile(t, s.fx.CanaryFiles[0], s.path("run/secrets/officina/ca.key"), 0o600)
	copyFile(t, s.fx.CanaryFiles[1], s.path("run/secrets/officina/ssh_ed25519"), 0o644)
	_, err := config.CheckSecretFiles(s.cfg, s.root)
	if err == nil {
		t.Fatal("canary files accepted as keys")
	}
	if strings.Contains(err.Error(), s.fx.Canary) {
		t.Fatalf("error contains secret content: %v", err)
	}
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("want a validation error, got %v", err)
	}
	fields := map[string]bool{}
	for _, fe := range ve.Errors {
		fields[fe.Field] = true
		if strings.Contains(fe.Reason, s.fx.Canary) {
			t.Errorf("reason contains secret content: %q", fe.Reason)
		}
	}
	if !fields["access.sshPrivateKey.path"] {
		t.Errorf("wide SSH key not reported: %+v", ve.Errors)
	}
	if !fields["certificateAuthority.privateKey"] {
		t.Errorf("CA key that is not a key not reported: %+v", ve.Errors)
	}
}

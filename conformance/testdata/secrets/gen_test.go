// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package secrets_test

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/officina-sdv/officina-sdv/conformance/testdata/secrets"
)

func cert(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(read(t, p))
	if b == nil {
		t.Fatalf("%s: no PEM block", p)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func key(t *testing.T, p string) crypto.Signer {
	t.Helper()
	b, _ := pem.Decode(read(t, p))
	if b == nil {
		t.Fatalf("%s: no PEM block", p)
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k.(crypto.Signer)
}

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func matches(t *testing.T, certPath, keyPath string) bool {
	return reflect.DeepEqual(cert(t, certPath).PublicKey, key(t, keyPath).Public())
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestGenerate(t *testing.T) {
	f, err := secrets.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	ca := cert(t, f.CACert)
	if !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || now.After(ca.NotAfter) || now.Before(ca.NotBefore) {
		t.Error("valid CA is not a current CA with keyCertSign")
	}
	if !matches(t, f.CACert, f.CAKey) {
		t.Error("CA key does not match the CA certificate")
	}
	if matches(t, f.CACert, f.MismatchedCAKey) {
		t.Error("mismatched CA key matches the CA certificate")
	}
	if exp := cert(t, f.ExpiredCACert); !exp.IsCA || !now.After(exp.NotAfter) {
		t.Error("expired CA is not expired")
	}
	if nk := cert(t, f.NoKeyCertSignCACert); !nk.IsCA || nk.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Error("CA without keyCertSign has keyCertSign")
	}
	if leaf := cert(t, f.LeafCert); leaf.IsCA {
		t.Error("leaf certificate is a CA")
	}

	signer, err := ssh.ParsePrivateKey(read(t, f.SSHKey))
	if err != nil {
		t.Fatal(err)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Errorf("SSH key type %s", signer.PublicKey().Type())
	}
	if !strings.HasPrefix(f.SSHPublicKey, "ssh-ed25519 ") {
		t.Error("SSH public key line")
	}

	for _, p := range append([]string{f.CAKey, f.MismatchedCAKey, f.ExpiredCAKey, f.NoKeyCertSignCAKey, f.LeafKey, f.SSHKey}, f.CanaryFiles...) {
		if m := mode(t, p); m != 0o600 {
			t.Errorf("%s: mode %o, want 600", p, m)
		}
	}
	if m := mode(t, f.WideModeKey); m != 0o644 {
		t.Errorf("wide-mode key: mode %o, want 644", m)
	}

	if !strings.HasPrefix(f.Canary, "officina-canary-") || len(f.Canary) < 40 || len(f.CanaryFiles) == 0 {
		t.Fatalf("canary %q", f.Canary)
	}
	for _, p := range f.CanaryFiles {
		if !strings.Contains(string(read(t, p)), f.Canary) {
			t.Errorf("%s does not hold the canary", p)
		}
	}
	g, err := secrets.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if g.Canary == f.Canary {
		t.Error("canary marker is not random")
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// cannedSigner answers the signing script with a fixed result.
type cannedSigner struct{ res remote.Result }

func (c cannedSigner) Run(context.Context, string, string, []byte) (remote.Result, error) {
	return c.res, nil
}

// issued returns a client certificate for key with the common name, then the CA.
func issued(t *testing.T, ca *clientCA, key *ecdsa.PrivateKey, cn string) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ca.pem...)
}

func TestClientCertificateRefusesWrongAnswers(t *testing.T) {
	ca := newClientCA(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string][]byte{
		"another key":  issued(t, ca, other, "officina-bootloader:"+runID),
		"no PEM":       []byte("signed\n"),
		"only the CA":  ca.pem,
		"garbage cert": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
	} {
		req := request(t, cannedSigner{res: remote.Result{Stdout: out}})
		if cred, err := identity.ClientCertificate(context.Background(), req); err == nil {
			t.Errorf("%s: accepted %+v", name, cred)
		}
		if entries, _ := os.ReadDir(req.RunDir); len(entries) != 0 {
			t.Errorf("%s: files written on a refusal: %v", name, entries)
		}
	}
	if _, err := identity.ClientCertificate(context.Background(), identity.CertRequest{Host: firstHost}); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Errorf("incomplete request: %v", err)
	}
}

func TestClientCertificateNamesTheRun(t *testing.T) {
	// A signer that changes the subject: the certificate names another run.
	req := request(t, renamingSigner{inner: &signingServer{t: t, ca: newClientCA(t)}})
	if _, err := identity.ClientCertificate(context.Background(), req); err == nil || !strings.Contains(err.Error(), "officina-bootloader:another-run") {
		t.Errorf("a certificate for another run: %v", err)
	}
}

// renamingSigner signs the CSR's key under the common name of another run.
type renamingSigner struct{ inner *signingServer }

func (r renamingSigner) Run(_ context.Context, _, _ string, stdin []byte) (remote.Result, error) {
	block, _ := pem.Decode(stdin)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return remote.Result{ExitCode: 1}, nil
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "officina-bootloader:another-run"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}, r.inner.ca.cert, csr.PublicKey, r.inner.ca.key)
	if err != nil {
		return remote.Result{ExitCode: 1}, nil
	}
	return remote.Result{Stdout: append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), r.inner.ca.pem...)}, nil
}

func TestClientCertificateRunDirNotWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	srv := &signingServer{t: t, ca: newClientCA(t)}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	req := request(t, renamingFree{srv})
	req.RunDir = filepath.Join(parent, "run")
	if _, err := identity.ClientCertificate(context.Background(), req); err == nil {
		t.Error("credentials written into a directory that cannot be created")
	}
	req.RunDir = parent
	if _, err := identity.ClientCertificate(context.Background(), req); err == nil {
		t.Error("credentials written into a read-only directory")
	}
	if entries, _ := os.ReadDir(parent); len(entries) != 0 {
		t.Errorf("left over %v", entries)
	}
}

// renamingFree signs the CSR as it is (the signing script of stage 1).
type renamingFree struct{ s *signingServer }

func (r renamingFree) Run(_ context.Context, _, _ string, stdin []byte) (remote.Result, error) {
	block, _ := pem.Decode(stdin)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return remote.Result{ExitCode: 1}, nil
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(11), Subject: csr.Subject,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}, r.s.ca.cert, csr.PublicKey, r.s.ca.key)
	if err != nil {
		return remote.Result{ExitCode: 1}, nil
	}
	return remote.Result{Stdout: append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), r.s.ca.pem...)}, nil
}

func TestRoleRefusals(t *testing.T) {
	var rc identity.RoleChecker = identity.UnverifiedRoles{}
	if err := rc.Check(context.Background(), "apply"); err != nil {
		t.Errorf("before the identity provider every operation is allowed: %v", err)
	}
	e := &identity.RoleError{Operation: "apply"}
	if e.ExitCode() != 9 || !strings.Contains(e.Error(), "needs officina-admin") {
		t.Errorf("refusal %q exit %d", e.Error(), e.ExitCode())
	}
	e.Role = "officina-auditor"
	var err error = e
	var re *identity.RoleError
	if !errors.As(err, &re) || !strings.Contains(e.Error(), "officina-auditor may not run apply") {
		t.Errorf("refusal %q", e.Error())
	}
}

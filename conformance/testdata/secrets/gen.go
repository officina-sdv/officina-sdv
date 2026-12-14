// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package secrets generates secret fixtures at test time. Nothing it writes is
// committed: every file goes into a temporary directory of the calling test.
package secrets

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

// Fixtures names the generated files. Every key file has mode 0600 except
// WideModeKey, which has mode 0644.
type Fixtures struct {
	Dir string

	// CACert and CAKey are a valid intermediate CA certificate and its key.
	CACert string
	CAKey  string
	// MismatchedCAKey is a CA key that does not match CACert.
	MismatchedCAKey string
	// ExpiredCACert and ExpiredCAKey are a CA certificate that has expired.
	ExpiredCACert string
	ExpiredCAKey  string
	// NoKeyCertSignCACert is a CA certificate without the keyCertSign usage.
	NoKeyCertSignCACert string
	NoKeyCertSignCAKey  string
	// LeafCert and LeafKey are a certificate that is not a CA.
	LeafCert string
	LeafKey  string
	// SSHKey is an OpenSSH ed25519 private key; SSHPublicKey its public key line.
	SSHKey       string
	SSHPublicKey string
	// WideModeKey is a valid key file with mode 0644.
	WideModeKey string

	// Canary is a random marker. CanaryFiles hold secret values that contain it;
	// a leak check searches outputs for the marker.
	Canary      string
	CanaryFiles []string
}

// Generate writes the fixtures into dir, which must exist.
func Generate(dir string) (*Fixtures, error) {
	f := &Fixtures{Dir: dir}
	now := time.Now()

	root, rootKey, err := selfSigned("Officina SDV Test Root CA", now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}

	issue := func(name string, tmpl *x509.Certificate) (certPath, keyPath string, err error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", "", err
		}
		tmpl.SerialNumber = serial()
		tmpl.Subject = pkix.Name{CommonName: tmpl.Subject.CommonName}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &key.PublicKey, rootKey)
		if err != nil {
			return "", "", err
		}
		certPath = filepath.Join(dir, name+".crt")
		keyPath = filepath.Join(dir, name+".key")
		if err := writePEM(certPath, "CERTIFICATE", der, 0o644); err != nil {
			return "", "", err
		}
		return certPath, keyPath, writeKey(keyPath, key, 0o600)
	}

	if f.CACert, f.CAKey, err = issue("ca", caTemplate("Officina SDV Test Intermediate CA", now.Add(-time.Hour), now.Add(24*time.Hour), true)); err != nil {
		return nil, err
	}
	if f.ExpiredCACert, f.ExpiredCAKey, err = issue("expired-ca", caTemplate("Officina SDV Expired CA", now.Add(-48*time.Hour), now.Add(-24*time.Hour), true)); err != nil {
		return nil, err
	}
	if f.NoKeyCertSignCACert, f.NoKeyCertSignCAKey, err = issue("no-keycertsign-ca", caTemplate("Officina SDV CA Without Signing Usage", now.Add(-time.Hour), now.Add(24*time.Hour), false)); err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "leaf.lab1.example.org"},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"leaf.lab1.example.org"},
	}
	if f.LeafCert, f.LeafKey, err = issue("leaf", leaf); err != nil {
		return nil, err
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	f.MismatchedCAKey = filepath.Join(dir, "mismatched-ca.key")
	if err := writeKey(f.MismatchedCAKey, other, 0o600); err != nil {
		return nil, err
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "officina-test")
	if err != nil {
		return nil, err
	}
	f.SSHKey = filepath.Join(dir, "ssh_ed25519")
	if err := os.WriteFile(f.SSHKey, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	f.SSHPublicKey = string(ssh.MarshalAuthorizedKey(sshPub))

	wide, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	f.WideModeKey = filepath.Join(dir, "wide-mode.key")
	if err := writeKey(f.WideModeKey, wide, 0o644); err != nil {
		return nil, err
	}

	marker := make([]byte, 16)
	if _, err := rand.Read(marker); err != nil {
		return nil, err
	}
	f.Canary = "officina-canary-" + hex.EncodeToString(marker)
	for _, name := range []string{"canary-password", "canary-token"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(f.Canary+"-"+name+"\n"), 0o600); err != nil {
			return nil, err
		}
		f.CanaryFiles = append(f.CanaryFiles, p)
	}
	// os.WriteFile applies the umask; set the modes explicitly.
	for _, p := range append([]string{f.CAKey, f.MismatchedCAKey, f.ExpiredCAKey, f.NoKeyCertSignCAKey, f.LeafKey, f.SSHKey}, f.CanaryFiles...) {
		if err := os.Chmod(p, 0o600); err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(f.WideModeKey, 0o644); err != nil {
		return nil, err
	}
	return f, nil
}

func caTemplate(cn string, notBefore, notAfter time.Time, keyCertSign bool) *x509.Certificate {
	usage := x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign
	if keyCertSign {
		usage |= x509.KeyUsageCertSign
	}
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              usage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
}

func selfSigned(cn string, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := caTemplate(cn, notBefore, notAfter, true)
	tmpl.MaxPathLenZero = false
	tmpl.SerialNumber = serial()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		panic(fmt.Sprintf("serial: %v", err))
	}
	return n
}

func writeKey(path string, key *ecdsa.PrivateKey, mode os.FileMode) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return writePEM(path, "PRIVATE KEY", der, mode)
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

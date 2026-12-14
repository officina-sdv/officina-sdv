// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

const (
	// SignScript is the command, installed on the first server by stage 1,
	// that signs a CSR read on standard input with RKE2's client CA and prints
	// the client certificate followed by the cluster CA. The CA key never
	// leaves the server.
	SignScript = "sudo -n /usr/local/sbin/officina-sign-csr"
	// CredentialLifetime is the validity of the run's client certificate.
	CredentialLifetime = time.Hour
	// DeployerGroup is the organisation of the deployer's client certificate.
	DeployerGroup = "officina:deployer"
	// RunDir is where the run's credentials live: a tmpfs in the container,
	// never the state volume.
	RunDir = "/run/officina"
)

// CertRequest asks the first server for the run's client certificate.
type CertRequest struct {
	Transport remote.Transport
	// Host is the first server.
	Host  string
	RunID string
	// RunDir receives the key, the certificate and the kubeconfig.
	RunDir string
	// APIServer is the Kubernetes API URL written into the kubeconfig.
	APIServer string
}

// Credential is the run's short-lived cluster credential. Every file is in
// the run directory with mode 0600.
type Credential struct {
	Kubeconfig string
	CertFile   string
	KeyFile    string
	CAFile     string
	NotAfter   time.Time
}

// ClientCertificate creates a key in memory, sends a CSR for
// CN=officina-bootloader:<runId>, O=officina:deployer over SSH to the signing
// script on the first server and writes the key, the certificate and a
// kubeconfig into the run directory. Nothing is written when signing fails.
func ClientCertificate(ctx context.Context, r CertRequest) (*Credential, error) {
	if r.Transport == nil || r.Host == "" || r.RunID == "" || r.RunDir == "" || r.APIServer == "" {
		return nil, errors.New("client certificate: incomplete request")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "officina-bootloader:" + r.RunID, Organization: []string{DeployerGroup}},
	}, key)
	if err != nil {
		return nil, err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	cmd := fmt.Sprintf("%s --valid-seconds %d", SignScript, int(CredentialLifetime/time.Second))
	res, err := r.Transport.Run(ctx, r.Host, cmd, csrPEM)
	if err != nil {
		return nil, fmt.Errorf("request the client certificate from %s: %w", r.Host, err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("the signing script on %s exited %d: %s", r.Host, res.ExitCode, firstLine(res.Stderr))
	}
	cert, certPEM, caPEM, err := splitChain(res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("signing script on %s: %w", r.Host, err)
	}
	if !publicKeyEqual(cert, key) {
		return nil, fmt.Errorf("signing script on %s returned a certificate for another key", r.Host)
	}
	if cert.Subject.CommonName != "officina-bootloader:"+r.RunID {
		return nil, fmt.Errorf("signing script on %s returned a certificate for %q", r.Host, cert.Subject.CommonName)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return saveCredential(r, keyPEM, certPEM, caPEM, cert.NotAfter)
}

// saveCredential writes the key, the certificate, the cluster CA and a
// kubeconfig that uses them into the run directory, each with mode 0600;
// nothing is left when a write fails.
func saveCredential(r CertRequest, keyPEM, certPEM, caPEM []byte, notAfter time.Time) (*Credential, error) {
	cred := &Credential{
		Kubeconfig: filepath.Join(r.RunDir, "kubeconfig-"+r.RunID),
		CertFile:   filepath.Join(r.RunDir, "client-"+r.RunID+".crt"),
		KeyFile:    filepath.Join(r.RunDir, "client-"+r.RunID+".key"),
		CAFile:     filepath.Join(r.RunDir, "cluster-ca-"+r.RunID+".crt"),
		NotAfter:   notAfter,
	}
	kc, err := kubeconfig(r, cred, caPEM)
	if err != nil {
		return nil, err
	}
	files := []struct {
		path string
		data []byte
	}{{cred.KeyFile, keyPEM}, {cred.CertFile, certPEM}, {cred.CAFile, caPEM}, {cred.Kubeconfig, kc}}
	if err := os.MkdirAll(r.RunDir, 0o700); err != nil {
		return nil, err
	}
	for i, f := range files {
		if err := writePrivate(f.path, f.data); err != nil {
			for _, w := range files[:i+1] {
				_ = os.Remove(w.path)
			}
			return nil, err
		}
	}
	return cred, nil
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	const maxLen = 200
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	return s
}

// splitChain returns the client certificate and the CA certificates that
// follow it.
func splitChain(out []byte) (*x509.Certificate, []byte, []byte, error) {
	var certs [][]byte
	rest := out
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			certs = append(certs, pem.EncodeToMemory(block))
		}
	}
	if len(certs) < 2 {
		return nil, nil, nil, errors.New("expected the client certificate followed by the cluster CA")
	}
	block, _ := pem.Decode(certs[0])
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("client certificate: %w", err)
	}
	return cert, certs[0], bytes.Join(certs[1:], nil), nil
}

func publicKeyEqual(cert *x509.Certificate, key *ecdsa.PrivateKey) bool {
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Equal(&key.PublicKey)
}

func kubeconfig(r CertRequest, c *Credential, caPEM []byte) ([]byte, error) {
	const name = "officina"
	doc := map[string]any{
		"apiVersion":      "v1",
		"kind":            "Config",
		"current-context": name,
		"clusters": []any{map[string]any{"name": name, "cluster": map[string]any{
			"server":                     r.APIServer,
			"certificate-authority-data": base64.StdEncoding.EncodeToString(caPEM),
		}}},
		"users": []any{map[string]any{"name": "officina-bootloader", "user": map[string]any{
			"client-certificate": c.CertFile,
			"client-key":         c.KeyFile,
		}}},
		"contexts": []any{map[string]any{"name": name, "context": map[string]any{
			"cluster": name, "user": "officina-bootloader",
		}}},
	}
	return yaml.Marshal(doc)
}

// writePrivate writes a file with mode 0600 as a whole: beside it first, then
// in its place. A renewal replaces the run's credential files while the
// run's clients and the programs it started read them; none of them sees a
// file cut short or half written.
func writePrivate(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*") // created with mode 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Markers of credential material.
var (
	pemCredential = regexp.MustCompile(`-----BEGIN ((EC |RSA |ENCRYPTED |OPENSSH )?PRIVATE KEY|CERTIFICATE( REQUEST)?)-----`)
	jwtToken      = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{2,}\.eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{8,}`)
	kubeconfigDoc = regexp.MustCompile(`(?m)^kind:\s*Config\s*$`)
	kubeconfigKey = regexp.MustCompile(`(?m)^(clusters|users|contexts):`)
)

// ScanStateDir returns every file below dir that holds a key, a certificate,
// a token or a kubeconfig. A missing directory holds nothing.
func ScanStateDir(dir string) ([]string, error) {
	var found []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && p == dir {
				return filepath.SkipDir
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(p) //nolint:gosec // scanning the deployer's own directories
		if err != nil {
			return err
		}
		if holdsCredential(data) {
			found = append(found, p)
		}
		return nil
	})
	return found, err
}

func holdsCredential(data []byte) bool {
	return pemCredential.Match(data) || jwtToken.Match(data) ||
		(kubeconfigDoc.Match(data) && kubeconfigKey.Match(data))
}

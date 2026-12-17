// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// The test-only Git server of a kind lab.
const (
	// GitRepository is the repository's name below the server's root.
	GitRepository  = "officina-sdv.git"
	gitImageEntry  = "argocd-image" // the locked image that holds Git and the C library of the workstation's binary
	gitRoot        = "/srv"
	gitTLSDir      = "/srv/tls"
	gitRunner      = "/srv/lab-runner"
	gitCertFor     = 30 * 24 * time.Hour
	gitRenewWithin = 7 * 24 * time.Hour
)

func (r *Runner) gitServerName() string { return r.Lab.Kind.Cluster + "-git" }

// GitHost is the Git server's name in the lab zone.
func (l *Lab) GitHost() string { return "git." + l.DNSZone }

// GitURL is the URL the lab configuration's git.url names.
func (l *Lab) GitURL() string { return "https://" + l.GitHost() + "/" + GitRepository }

// GitServer runs the lab's test-only Git server, unless it runs already: a
// container on the kind network at kind.gitServer.address that serves the
// checkout's Git directory read-only and anonymously over HTTPS, with a
// certificate for git.<zone> from the lab CA. It never accepts pushes and
// publishes no port on the workstation. It prints the git.url to set and the
// lab resolver's record.
func (r *Runner) GitServer(ctx context.Context) error {
	g := r.Lab.Kind.GitServer
	if g == nil {
		return errors.New("the lab file has no kind.gitServer (address and caKey)")
	}
	image, err := r.lockedImage(gitImageEntry)
	if err != nil {
		return err
	}
	tlsDir := r.Lab.path("git")
	if err := r.gitCertificate(tlsDir, g); err != nil {
		return err
	}
	name := r.gitServerName()
	running, err := r.run(ctx, "engine", "inspect", "-f", "{{.State.Running}}", name)
	switch {
	case err == nil && strings.TrimSpace(running) == "true":
	case err == nil:
		if _, err := r.run(ctx, "engine", "start", name); err != nil {
			return err
		}
	default:
		self := r.Self
		if self == "" {
			if self, err = os.Executable(); err != nil {
				return err
			}
		}
		if _, err := r.run(ctx, "engine", "run", "-d", "--name", name, "--network", "kind", "--ip", g.Address,
			"--restart", "unless-stopped", "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL",
			"--security-opt", "no-new-privileges", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "-e", "HOME=/tmp",
			"-v", filepath.Join(r.RepoRoot, ".git")+":"+gitRoot+"/"+GitRepository+":ro",
			"-v", tlsDir+":"+gitTLSDir+":ro",
			"-v", self+":"+gitRunner+":ro",
			"--entrypoint", gitRunner, image,
			"kind", "git-serve", "--root", gitRoot, "--cert", gitTLSDir+"/tls.crt", "--key", gitTLSDir+"/tls.key", "--listen", ":443"); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(r.stdout(), "Test-only Git server %s at %s, read-only.\n"+
		"Lab configuration:\n  git:\n    url: %s\n"+
		"Lab resolver record: %s -> %s\n", name, g.Address, r.Lab.GitURL(), r.Lab.GitHost(), g.Address)
	return err
}

// lockedImage returns a locked image by digest.
func (r *Runner) lockedImage(entry string) (string, error) {
	data, err := os.ReadFile(r.LockFile)
	if err != nil {
		return "", err
	}
	var l lockFile
	if err := yaml.Unmarshal(data, &l); err != nil {
		return "", fmt.Errorf("%s: %w", r.LockFile, err)
	}
	for _, c := range l.Components {
		if c.Name == entry && c.Kind == "image" && strings.HasPrefix(c.Digest, "sha256:") {
			return c.Source + "@" + c.Digest, nil
		}
	}
	return "", fmt.Errorf("the lock %s has no image entry %s pinned by digest", r.LockFile, entry)
}

// gitCertificate writes the server certificate and key for git.<zone>, signed
// by the lab CA, unless a current one exists.
func (r *Runner) gitCertificate(dir string, g *GitServer) error {
	crtPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	host := r.Lab.GitHost()
	if data, err := os.ReadFile(crtPath); err == nil { //nolint:gosec // the lab's state directory
		if b, _ := pem.Decode(data); b != nil {
			if c, err := x509.ParseCertificate(b.Bytes); err == nil && c.VerifyHostname(host) == nil && time.Until(c.NotAfter) > gitRenewWithin {
				if _, err := os.Stat(keyPath); err == nil {
					return nil
				}
			}
		}
	}
	caCert, caKey, err := readCA(r.Lab.Kind.LabCA, g.CAKey)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(gitCertFor),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("git server certificate: %w", err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // mounted read-only into the Git server
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644) //nolint:gosec // a certificate
}

// readCA reads the lab CA certificate and its private key.
func readCA(certPath, keyPath string) (*x509.Certificate, crypto.Signer, error) {
	data, err := os.ReadFile(certPath) //nolint:gosec // named by the lab file
	if err != nil {
		return nil, nil, fmt.Errorf("lab CA: %w", err)
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, nil, fmt.Errorf("lab CA %s: no PEM certificate", certPath)
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("lab CA %s: %w", certPath, err)
	}
	kdata, err := os.ReadFile(keyPath) //nolint:gosec // named by the lab file
	if err != nil {
		return nil, nil, fmt.Errorf("lab CA key: %w", err)
	}
	kb, _ := pem.Decode(kdata)
	if kb == nil {
		return nil, nil, fmt.Errorf("lab CA key %s: no PEM key", keyPath)
	}
	var key any
	switch kb.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(kb.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(kb.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(kb.Bytes)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("lab CA key %s: %w", keyPath, err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("lab CA key %s: not a signing key", keyPath)
	}
	return cert, signer, nil
}

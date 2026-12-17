// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// gitEngine is the container engine for the Git server: inspect answers true
// while the container runs ($STATE.running), run starts it, rm removes it.
const gitEngine = `#!/bin/sh
printf '%s\n' "$*" >> "$LOG"
case "$1" in
  inspect) [ -f "$STATE.running" ] && echo true || exit 1 ;;
  run) touch "$STATE.running"; echo container-id ;;
  rm) rm -f "$STATE.running" ;;
esac
`

const gitLockYAML = lockYAML + `  - name: argocd-image
    kind: image
    version: v3.5.6
    source: quay.io/argoproj/argocd
    digest: sha256:3333333333333333333333333333333333333333333333333333333333333333
    licence: Apache-2.0
    stage: stage3
`

// writeCA writes a lab CA certificate and key.
func writeCA(t *testing.T, dir string) (cert *x509.Certificate, certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab0 root CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ = x509.ParseCertificate(der)
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, certPath, keyPath
}

type gitEnv struct {
	*env
	ca             *x509.Certificate
	engineLog      string
	repo, runnerAt string
}

func newGitEnv(t *testing.T) *gitEnv {
	t.Helper()
	e := &gitEnv{env: newEnv(t, "kind-node")}
	var keyPath string
	e.ca, e.lab.Kind.LabCA, keyPath = writeCA(t, e.dir)
	e.lab.Kind.GitServer = &GitServer{Address: "172.20.255.54", CAKey: keyPath}
	lock := filepath.Join(e.dir, "components.lock.yaml")
	if err := os.WriteFile(lock, []byte(gitLockYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	e.runner.LockFile = lock
	bin := t.TempDir()
	e.engineLog = filepath.Join(bin, "git-engine.log")
	e.runner.Engine = tool(t, bin, "engine", gitEngine, e.engineLog, filepath.Join(bin, "git-engine.state"))
	e.repo = t.TempDir()
	if err := os.Mkdir(filepath.Join(e.repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.runner.RepoRoot = e.repo
	e.runnerAt = "/opt/officina/lab-runner"
	e.runner.Self = e.runnerAt
	return e
}

func (e *gitEnv) runs() []string {
	var out []string
	for _, l := range readLines(e.t, e.engineLog) {
		if strings.HasPrefix(l, "run ") {
			out = append(out, l)
		}
	}
	return out
}

// lab-runner kind git-server runs the test-only Git server of a kind lab: a
// container on the kind network at its fixed address, with a read-only root
// filesystem, the workstation user, no capabilities and no new privileges,
// from the locked Argo CD image (which has Git and the C library of the
// workstation's lab-runner binary). The checkout's Git directory
// and the server certificate are mounted read-only, and the lab-runner binary
// serves them; no port is published on the workstation. The certificate is
// for git.<zone>, server authentication only, from the lab CA. The command
// prints the git.url to set and the resolver record.
func TestGitServerRunsReadOnlyFromTheLabCA(t *testing.T) {
	e := newGitEnv(t)
	if err := e.runner.GitServer(context.Background()); err != nil {
		t.Fatalf("git-server: %v", err)
	}
	state := e.lab.Kind.StateDir
	data, err := os.ReadFile(filepath.Join(state, "git", "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("tls.crt is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(e.ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "git.lab0.example.org",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Errorf("server certificate: %v", err)
	}
	if !slices.Equal(cert.DNSNames, []string{"git.lab0.example.org"}) || cert.IsCA {
		t.Errorf("certificate names %v, CA %t", cert.DNSNames, cert.IsCA)
	}
	if d := time.Until(cert.NotAfter); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Errorf("certificate valid for %s, want about 30 days", d)
	}
	if st, err := os.Stat(filepath.Join(state, "git", "tls.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("tls.key %v %v, want mode 0600", st, err)
	}

	runs := e.runs()
	if len(runs) != 1 {
		t.Fatalf("container runs %v, want one", runs)
	}
	run := runs[0]
	for _, want := range []string{
		"-d", "--name officina-lab0-git", "--network kind", "--ip 172.20.255.54", "--restart unless-stopped",
		"--read-only", "--tmpfs /tmp", "--cap-drop ALL", "--security-opt no-new-privileges",
		fmt.Sprintf("--user %d:%d", os.Getuid(), os.Getgid()), "-e HOME=/tmp",
		"-v " + filepath.Join(e.repo, ".git") + ":/srv/officina-sdv.git:ro",
		"-v " + filepath.Join(state, "git") + ":/srv/tls:ro",
		"-v " + e.runnerAt + ":/srv/lab-runner:ro",
		"--entrypoint /srv/lab-runner",
		"quay.io/argoproj/argocd@sha256:3333333333333333333333333333333333333333333333333333333333333333",
		"kind git-serve --root /srv --cert /srv/tls/tls.crt --key /srv/tls/tls.key --listen :443",
	} {
		if !strings.Contains(run, want) {
			t.Errorf("container run lacks %q:\n%s", want, run)
		}
	}
	if strings.Contains(run, " -p ") || strings.Contains(run, "--publish") {
		t.Errorf("the Git server publishes a port on the workstation:\n%s", run)
	}
	out := e.out.String()
	for _, want := range []string{"url: https://git.lab0.example.org/officina-sdv.git", "git.lab0.example.org", "172.20.255.54"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	// A running server is left alone.
	if err := e.runner.GitServer(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(e.runs()); n != 1 {
		t.Errorf("%d container runs after a second git-server, want 1", n)
	}
}

// Without its settings the command refuses and names them.
func TestGitServerNeedsItsSettings(t *testing.T) {
	e := newGitEnv(t)
	e.lab.Kind.GitServer = nil
	if err := e.runner.GitServer(context.Background()); err == nil || !strings.Contains(err.Error(), "kind.gitServer") {
		t.Fatalf("git-server: %v, want a refusal naming kind.gitServer", err)
	}
}

// lab-runner kind delete removes the Git server with the cluster.
func TestDeleteRemovesTheGitServer(t *testing.T) {
	e := newGitEnv(t)
	if err := e.runner.GitServer(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := e.runner.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(readLines(t, e.engineLog), "rm -f officina-lab0-git") {
		t.Errorf("engine calls %v lack rm -f officina-lab0-git", readLines(t, e.engineLog))
	}
}

// The lab file names the Git server's address and the lab CA's key.
func TestLoadLabReadsTheGitServer(t *testing.T) {
	dir := t.TempDir()
	base := string(mustRead(t, writeLab(t, dir, "kind", "kind-node")))
	for name, tc := range map[string]struct {
		section string
		ok      bool
	}{
		"valid":        {"  gitServer: {address: 172.20.255.54, caKey: /home/u/lab/ca/lab-root-ca.key}\n", true},
		"relative key": {"  gitServer: {address: 172.20.255.54, caKey: ca/lab-root-ca.key}\n", false},
		"bad address":  {"  gitServer: {address: git, caKey: /home/u/lab/ca/lab-root-ca.key}\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "lab.yaml")
			if err := os.WriteFile(p, []byte(base+tc.section), 0o600); err != nil {
				t.Fatal(err)
			}
			l, err := LoadLab(p)
			if tc.ok && (err != nil || l.Kind.GitServer == nil || l.Kind.GitServer.Address != "172.20.255.54") {
				t.Fatalf("load: %+v %v", l, err)
			}
			if !tc.ok && err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	data, err := os.ReadFile(p) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	return data
}

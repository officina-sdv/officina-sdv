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
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
)

const (
	runID     = "01JBQ5X3Z9K8M2N4P6R7T0V1W2"
	firstHost = "192.0.2.11"
	apiServer = "https://192.0.2.11:6443"
)

// clientCA stands for RKE2's client CA on the first server.
type clientCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newClientCA(t *testing.T) *clientCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rke2-client-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &clientCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// signingServer records every command through the shared fake and answers the
// signing script like the script that stage 1 installs: it reads a CSR on
// standard input and prints the signed client certificate followed by the
// cluster CA.
type signingServer struct {
	*remotetest.Fake
	t        *testing.T
	ca       *clientCA
	csr      *x509.CertificateRequest
	validity time.Duration
}

var validSeconds = regexp.MustCompile(`--valid-seconds (\d+)`)

func (s *signingServer) Run(ctx context.Context, host, cmd string, stdin []byte) (remote.Result, error) {
	res, err := s.Fake.Run(ctx, host, cmd, stdin)
	if err != nil || !strings.HasPrefix(cmd, identity.SignScript) {
		return res, err
	}
	block, _ := pem.Decode(stdin)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return remote.Result{ExitCode: 1, Stderr: []byte("no CSR on standard input")}, nil
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return remote.Result{ExitCode: 1, Stderr: []byte("bad CSR")}, nil
	}
	m := validSeconds.FindStringSubmatch(cmd)
	if m == nil {
		return remote.Result{ExitCode: 2, Stderr: []byte("--valid-seconds is required")}, nil
	}
	secs, _ := strconv.Atoi(m[1])
	s.csr, s.validity = csr, time.Duration(secs)*time.Second
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      csr.Subject,
		NotBefore:    now,
		NotAfter:     now.Add(s.validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, s.ca.cert, csr.PublicKey, s.ca.key)
	if err != nil {
		s.t.Fatal(err)
	}
	out := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), s.ca.pem...)
	return remote.Result{Stdout: out}, nil
}

func request(t *testing.T, transport remote.Transport) identity.CertRequest {
	t.Helper()
	return identity.CertRequest{
		Transport: transport,
		Host:      firstHost,
		RunID:     runID,
		RunDir:    t.TempDir(),
		APIServer: apiServer,
	}
}

func TestClientCertificate(t *testing.T) {
	// Nothing outside the run directory may be written: point HOME and the
	// temporary directory at directories that are scanned afterwards.
	home, tmp := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", tmp)

	srv := &signingServer{Fake: &remotetest.Fake{}, t: t, ca: newClientCA(t)}
	req := request(t, srv)
	cred, err := identity.ClientCertificate(context.Background(), req)
	if err != nil {
		t.Fatalf("client certificate: %v", err)
	}

	// The CSR names the run and the deployer group.
	if srv.csr == nil {
		t.Fatal("no CSR was sent to the signing script")
	}
	if cn := srv.csr.Subject.CommonName; cn != "officina-bootloader:"+runID {
		t.Errorf("CSR CN %q", cn)
	}
	if o := srv.csr.Subject.Organization; !slices.Equal(o, []string{"officina:deployer"}) {
		t.Errorf("CSR O %v", o)
	}
	if srv.validity != identity.CredentialLifetime || identity.CredentialLifetime != time.Hour {
		t.Errorf("requested validity %v (lifetime %v), want 1h", srv.validity, identity.CredentialLifetime)
	}

	// Exactly one command, the signing script, on the first server.
	calls := srv.Calls()
	if len(calls) != 1 || calls[0].Host != firstHost || !strings.HasPrefix(calls[0].Cmd, identity.SignScript) {
		t.Fatalf("commands: %+v", calls)
	}
	for _, c := range calls {
		if strings.Contains(c.Cmd, "rke2.yaml") || strings.Contains(string(c.Stdin), "PRIVATE KEY") {
			t.Errorf("command reads the admin kubeconfig or sends a private key: %+v", c)
		}
	}

	// The certificate, key and kubeconfig stay in the run directory, mode 0600.
	for name, p := range map[string]string{"kubeconfig": cred.Kubeconfig, "certificate": cred.CertFile, "key": cred.KeyFile} {
		if !strings.HasPrefix(p, req.RunDir+string(filepath.Separator)) {
			t.Errorf("%s %q is outside the run directory %q", name, p, req.RunDir)
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s mode %v, want 0600 or narrower", name, st.Mode().Perm())
		}
	}
	certPEM, err := os.ReadFile(cred.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "officina-bootloader:"+runID || !slices.Equal(cert.Subject.Organization, []string{"officina:deployer"}) {
		t.Errorf("certificate subject %v", cert.Subject)
	}
	if !cred.NotAfter.Equal(cert.NotAfter) || cert.NotAfter.Sub(cert.NotBefore) > time.Hour {
		t.Errorf("certificate validity %v..%v (credential %v)", cert.NotBefore, cert.NotAfter, cred.NotAfter)
	}

	var kc struct {
		Clusters []struct {
			Cluster struct {
				Server string `json:"server"`
			} `json:"cluster"`
		} `json:"clusters"`
	}
	data, err := os.ReadFile(cred.Kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &kc); err != nil {
		t.Fatal(err)
	}
	if len(kc.Clusters) != 1 || kc.Clusters[0].Cluster.Server != apiServer {
		t.Errorf("kubeconfig clusters: %+v", kc.Clusters)
	}

	for _, dir := range []string{home, tmp} {
		if found, err := identity.ScanStateDir(dir); err != nil || len(found) != 0 {
			t.Errorf("credential material outside the run directory in %s: %v %v", dir, found, err)
		}
	}
}

func TestClientCertificateSigningFails(t *testing.T) {
	f := (&remotetest.Fake{}).On("", regexp.QuoteMeta(identity.SignScript), remote.Result{ExitCode: 1, Stderr: []byte("signing failed")})
	req := request(t, f)
	if _, err := identity.ClientCertificate(context.Background(), req); err == nil {
		t.Fatal("a failed signing returned a credential")
	}
	entries, err := os.ReadDir(req.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("files left in the run directory after a failure: %v", entries)
	}
}

func TestClientCertificateUnreachable(t *testing.T) {
	f := (&remotetest.Fake{}).Unreachable(firstHost)
	if _, err := identity.ClientCertificate(context.Background(), request(t, f)); err == nil {
		t.Fatal("an unreachable server returned a credential")
	}
}

// stateDir lays out the files a run leaves on the deployer's state volume.
func stateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"install-state.json": `{"labName":"lab1","firstPlanAt":"2026-10-30T08:00:00Z"}`,
		"run.lock":           "",
		"audit-spool/01JBQ7A0B1C2D3E4F5G6H7J8K9.ndjson": `{"source":"deployer","what":{"action":"deployer.plan"}}` + "\n",
		"alerts-spool/01JBQ7A0B1C2D3E4F5G6H7J8K9.json":  `{"account":"deployer/unverified-identity","reason":"identity provider down"}`,
		"handover/recovery-shares-" + runID + ".txt":    "# unseal-key shares\nunseal-1 c2hhcmUtb25l\n# recovery shares\nrecovery-1 c2hhcmUtdHdv\n",
	}
	for rel, content := range files {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestScanStateDirAllowsRunFiles(t *testing.T) {
	found, err := identity.ScanStateDir(stateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 0 {
		t.Fatalf("allowed files reported: %v", found)
	}
}

func TestScanStateDirFindsCredentials(t *testing.T) {
	ca := newClientCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	token := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJqZG9lIn0.c2lnbmF0dXJlLXNpZ25hdHVyZQ"
	kubeconfig := "apiVersion: v1\nkind: Config\nclusters:\n- name: lab1\n  cluster:\n    server: " + apiServer + "\n"
	cases := map[string]string{
		"key in a file":                 keyPEM,
		"certificate in a file":         string(ca.pem),
		"token in the audit spool":      `{"token":"` + token + `"}`,
		"kubeconfig in a file":          kubeconfig,
		"key appended to the hand-over": keyPEM,
	}
	paths := map[string]string{
		"key in a file":                 "client.key",
		"certificate in a file":         "tmp/client.crt",
		"token in the audit spool":      "audit-spool/01JBQ7A0B1C2D3E4F5G6H7J8K0.ndjson",
		"kubeconfig in a file":          "kubeconfig",
		"key appended to the hand-over": "handover/recovery-shares-" + runID + ".txt",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dir := stateDir(t)
			p := filepath.Join(dir, paths[name])
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprint(f, content); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			found, err := identity.ScanStateDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(found, p) {
				t.Fatalf("%s not reported: %v", p, found)
			}
			if len(found) != 1 {
				t.Errorf("clean files reported too: %v", found)
			}
		})
	}
}

// A state volume that does not exist yet holds nothing.
func TestScanStateDirMissingDirectory(t *testing.T) {
	found, err := identity.ScanStateDir(filepath.Join(t.TempDir(), "absent"))
	if err != nil || len(found) != 0 {
		t.Errorf("missing directory: %v %v", found, err)
	}
}

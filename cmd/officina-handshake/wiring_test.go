// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/fakes"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

const (
	saJWT      = "sa-jwt-canary-0123456789"
	tempAdminP = "temporary-admin-password-canary"
)

// jobLab is a secret store that accepts the job's service-account token
// and a tools endpoint (identity provider, registry, S3 store, Kubernetes
// API) that answers only the temporary administrator's Secret and fails
// everything else with 503, so every job gets past its secret store login
// and fails at its first tool call.
type jobLab struct {
	t     *testing.T
	dir   string
	bao   *fakes.Bao
	baoS  *httptest.Server
	tools *httptest.Server
	calls []string
	// posts are the bodies of Secrets created in officina-handshake.
	posts [][]byte
}

func newJobLab(t *testing.T) *jobLab {
	t.Helper()
	l := &jobLab{t: t, dir: t.TempDir(), bao: fakes.NewBao(defaultRole, saJWT)}
	l.baoS = httptest.NewServer(l.bao)
	t.Cleanup(l.baoS.Close)
	l.tools = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.calls = append(l.calls, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/api/v1/namespaces/keycloak/secrets/keycloak-initial-admin" && r.Header.Get("Authorization") == "Bearer "+saJWT {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"name": "keycloak-initial-admin", "namespace": "keycloak"},
				"data": map[string]string{
					"username": base64.StdEncoding.EncodeToString([]byte("temp-admin")),
					"password": base64.StdEncoding.EncodeToString([]byte(tempAdminP)),
				}})
			return
		}
		if r.URL.Path == "/api/v1/namespaces/officina-handshake/secrets" && r.Method == http.MethodPost && r.Header.Get("Authorization") == "Bearer "+saJWT {
			b, _ := io.ReadAll(r.Body)
			l.posts = append(l.posts, b)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(b)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/officina-handshake/secrets/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(l.tools.Close)
	l.write("token", saJWT)
	return l
}

func (l *jobLab) write(name, content string) string {
	l.t.Helper()
	p := filepath.Join(l.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		l.t.Fatal(err)
	}
	return p
}

// flags are the shared flags pointing every tool at the lab's endpoints.
func (l *jobLab) flags(extra ...string) []string {
	return append([]string{
		"--zone=lab1.example.org", "--openbao-addr=" + l.baoS.URL, "--token-file=" + filepath.Join(l.dir, "token"),
		"--keycloak-url=" + l.tools.URL, "--harbor-url=" + l.tools.URL, "--api-server=" + l.tools.URL,
		"--rgw-endpoint=" + l.tools.URL, "--cluster-ca=",
	}, extra...)
}

func (l *jobLab) run(name string, extra ...string) (int, string, string) {
	l.t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), append([]string{name}, l.flags(extra...)...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func requireNoSecret(t *testing.T, where string, s string) {
	t.Helper()
	for _, secret := range []string{saJWT, "fake-token", tempAdminP} {
		if strings.Contains(s, secret) {
			t.Errorf("%s shows a secret value: %q", where, s)
		}
	}
}

// labCA writes a self-signed CA certificate.
func labCA(t *testing.T, l *jobLab) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Lab CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return l.write("lab-ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

// Every job logs in to the secret store with its service-account token,
// reaches its first tool, reports the tool's failure with "changes: 0" and
// exit 1, and never shows a token or password.
func TestEveryJobReportsItsFirstToolFailure(t *testing.T) {
	cases := map[string][]string{
		"sso":                         {"--admin-email=admin@example.org", "--admin-name=Lab Administrator"},
		"harbor":                      nil,
		"rotate-harbor-admin":         nil,
		"rotate-keycloak-break-glass": nil,
		"break-glass-issue":           {"--account=keycloak", "--handover-secret=break-glass-keycloak-run1"},
		"rotate-robots":               nil,
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			l := newJobLab(t)
			code, out, errOut := l.run(name, extra...)
			if code != 1 {
				t.Fatalf("exit %d, want 1; stdout %q stderr %q", code, out, errOut)
			}
			// The sso job created the token Secrets of the SSO account and
			// of the rotation's executor before the identity provider
			// failed: two changes.
			want := "changes: 0"
			if name == "sso" {
				want = "changes: 2"
			}
			if !strings.Contains(out, want) || !strings.Contains(errOut, "officina-handshake "+name+":") {
				t.Errorf("stdout %q stderr %q", out, errOut)
			}
			if l.bao.Denied != 0 {
				t.Errorf("%d secret store requests without the token", l.bao.Denied)
			}
			requireNoSecret(t, "stdout", out)
			requireNoSecret(t, "stderr", errOut)
		})
	}
}

func TestBreakGlassIssueOfTheRegistryReachesTheRegistry(t *testing.T) {
	l := newJobLab(t)
	ids := l.write("ci.json", `[{"name":"officina-ci","namespace":"officina-workflows","projects":[{"project":"officina-mirror","access":"pull"}]}]`)
	l.bao.Data["officina/harbor/admin"] = map[string]string{"password": "registry-admin-canary"}
	code, out, errOut := l.run("break-glass-issue", "--account=harbor", "--ci-identities="+ids, "--handover-secret=break-glass-harbor-run1")
	if code != 1 || strings.Contains(out+errOut, "registry-admin-canary") {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	if len(l.calls) == 0 {
		t.Error("the registry was never called")
	}
}

// The sso job reads the operator's temporary administrator while the
// handshake's own client is missing, and needs the first administrator's
// e-mail.
func TestSSOJobReadsTheTemporaryAdministrator(t *testing.T) {
	l := newJobLab(t)
	if code, _, errOut := l.run("sso"); code != 1 || !strings.Contains(errOut, "missing --admin-email") {
		t.Errorf("without --admin-email: exit %d stderr %q", code, errOut)
	}
	l = newJobLab(t)
	d, err := connect(context.Background(), sharedFlags{zone: "lab1.example.org", openbaoAddr: l.baoS.URL, openbaoRole: defaultRole,
		tokenFile: filepath.Join(l.dir, "token"), apiServer: l.tools.URL, tempAdmin: "keycloak/keycloak-initial-admin",
		adminEmail: "admin@example.org", adminName: "Lab Administrator"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := d.ssoConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TempAdminUser != "temp-admin" || cfg.TempAdminPassword != tempAdminP || cfg.AdminEmail != "admin@example.org" || cfg.Zone != "lab1.example.org" {
		t.Errorf("sso config: user %q zone %q email %q", cfg.TempAdminUser, cfg.Zone, cfg.AdminEmail)
	}
	d.flags.tempAdmin = "keycloak/missing"
	if _, err := d.ssoConfig(context.Background()); err == nil {
		t.Error("a missing temporary administrator Secret was not reported")
	}
	if got := d.keycloak().BaseURL; got != "https://keycloak.lab1.example.org" {
		t.Errorf("identity provider %q", got)
	}
}

func TestConnectFailures(t *testing.T) {
	l := newJobLab(t)
	f := sharedFlags{zone: "z", openbaoAddr: l.baoS.URL, openbaoRole: defaultRole, tokenFile: filepath.Join(l.dir, "absent")}
	if _, err := connect(context.Background(), f, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "service-account token") {
		t.Errorf("missing token: %v", err)
	}
	f.tokenFile = l.write("wrong", "another-jwt")
	if _, err := connect(context.Background(), f, &bytes.Buffer{}); err == nil || strings.Contains(err.Error(), "another-jwt") {
		t.Errorf("refused login: %v", err)
	}
	f.tokenFile, f.openbaoCA = filepath.Join(l.dir, "token"), l.write("not-a-ca", "nothing")
	if _, err := connect(context.Background(), f, &bytes.Buffer{}); err == nil {
		t.Error("a CA file without a certificate was accepted")
	}
	f.openbaoCA, f.clusterCA = "", l.write("not-a-ca", "nothing")
	if _, err := connect(context.Background(), f, &bytes.Buffer{}); err == nil {
		t.Error("a cluster CA file without a certificate was accepted")
	}
}

func TestHarborConfigReadsTheCIIdentities(t *testing.T) {
	l := newJobLab(t)
	d := &deps{flags: sharedFlags{zone: "lab1.example.org", harborURL: l.tools.URL + "/"}}
	cfg, err := d.harborConfig()
	if err != nil || len(cfg.Identities) != 0 || cfg.Zone != "lab1.example.org" {
		t.Errorf("without identities: %+v %v", cfg, err)
	}
	if got := d.harbor().BaseURL; got != l.tools.URL {
		t.Errorf("registry %q, want the URL without its trailing slash", got)
	}
	d.flags.identities = l.write("ci.json", `[{"name":"officina-ci","namespace":"officina-workflows","projects":[{"project":"officina-mirror","access":"pull"},{"project":"officina-integration","access":"push"}]}]`)
	cfg, err = d.harborConfig()
	if err != nil || len(cfg.Identities) != 1 || cfg.Identities[0].Name != "officina-ci" || len(cfg.Identities[0].Projects) != 2 ||
		cfg.Identities[0].Projects[1].Access != "push" {
		t.Errorf("identities %+v %v", cfg.Identities, err)
	}
	d.flags.identities = l.write("bad.json", `{"name":`)
	if _, err := d.harborConfig(); err == nil || !strings.Contains(err.Error(), "bad.json") {
		t.Errorf("invalid identities: %v", err)
	}
	d.flags.identities = filepath.Join(l.dir, "absent.json")
	if _, err := d.harborConfig(); err == nil {
		t.Error("a missing identities file was accepted")
	}
	if got := (sharedFlags{zone: "z"}).harbor(); got != "https://harbor.z" {
		t.Errorf("default registry %q", got)
	}
	if got := (sharedFlags{zone: "z"}).keycloak(); got != "https://keycloak.z" {
		t.Errorf("default identity provider %q", got)
	}
}

// The S3 store job trusts the identity provider through the lab CA's
// thumbprints and those of the realm's signing certificates, and uses the
// administration user's key.
func TestRGWJob(t *testing.T) {
	l := newJobLab(t)
	if code, _, errOut := l.run("rgw"); code != 1 || !strings.Contains(errOut, "missing --openbao-ca") {
		t.Errorf("without the lab CA: exit %d stderr %q", code, errOut)
	}
	ca := labCA(t, l)
	creds := filepath.Join(l.dir, "rgw-admin")
	l.write("rgw-admin/AccessKey", "AKIDADMIN")
	l.write("rgw-admin/SecretKey", "rgw-admin-secret-canary")
	code, out, errOut := l.run("rgw", "--openbao-ca="+ca, "--rgw-credentials="+creds)
	if code != 1 || !strings.Contains(out, "changes: 0") || strings.Contains(out+errOut, "rgw-admin-secret-canary") {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	// Its first tool is the identity provider's keys document.
	if !slices.Contains(l.calls, "GET /realms/officina/protocol/openid-connect/certs") {
		t.Errorf("the realm's keys were never read: %v", l.calls)
	}
	code, _, errOut = l.run("rgw", "--openbao-ca="+ca, "--rgw-credentials=secret:bad")
	if code != 1 || !strings.Contains(errOut, "secret:<namespace>/<name>") {
		t.Errorf("bad credentials reference: exit %d stderr %q", code, errOut)
	}
}

// The rotation job needs its inventory and the handshake's own client
// secret before it reaches the identity provider.
func TestRotateSecretsJob(t *testing.T) {
	l := newJobLab(t)
	if code, _, errOut := l.run("rotate-secrets", "--inventory="+filepath.Join(l.dir, "absent.yaml")); code != 1 || !strings.Contains(errOut, "absent.yaml") {
		t.Errorf("missing inventory: exit %d stderr %q", code, errOut)
	}
	inv := "../../charts/platform/handshake/managed-secrets.yaml"
	code, _, errOut := l.run("rotate-secrets", "--inventory="+inv)
	if code != 1 || !strings.Contains(errOut, "no client secret at "+sso.HandshakeClientPath) {
		t.Errorf("without the handshake client: exit %d stderr %q", code, errOut)
	}
	l.bao.Data[strings.TrimPrefix(sso.HandshakeClientPath, "kv/")] = map[string]string{"clientSecret": "handshake-client-canary"}
	rotated := filepath.Join(l.dir, "rotated.json")
	code, out, errOut := l.run("rotate-secrets", "--inventory="+inv, "--rotated-file="+rotated)
	if code != 1 || strings.Contains(out+errOut, "handshake-client-canary") {
		t.Errorf("identity provider down: exit %d stdout %q stderr %q", code, out, errOut)
	}
}

func TestWriteRotated(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	p := filepath.Join(dir, "rotated.json")
	if err := writeRotated(p, nil, &out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "[]" || out.String() != "rotated: []\n" {
		t.Errorf("nothing rotated: file %q stdout %q", b, out.String())
	}
	out.Reset()
	if err := writeRotated(p, []string{"sso-harbor", "keycloak-db"}, &out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != `["sso-harbor","keycloak-db"]` {
		t.Errorf("file %q", b)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	if err := writeRotated("", []string{"a"}, &out); err != nil {
		t.Error(err)
	}
	if err := writeRotated(filepath.Join(dir, "absent", "x.json"), []string{"a"}, &out); err == nil {
		t.Error("an unwritable rotated file was not reported")
	}
}

// After a rotation the registry gets the new client secret through its API.
func TestToolsApplyTheRotatedClientSecrets(t *testing.T) {
	l := newJobLab(t)
	d, err := connect(context.Background(), sharedFlags{zone: "lab1.example.org", openbaoAddr: l.baoS.URL, openbaoRole: defaultRole,
		tokenFile: filepath.Join(l.dir, "token"), harborURL: l.tools.URL, apiServer: l.tools.URL}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	tl := tools{d}
	if err := tl.SetHarborClientSecret(context.Background(), "ignored"); err == nil {
		t.Error("the registry update passed with the registry down")
	}
}

// The sso job's store maps an existing entry to the sso package's refusal.
func TestSSOStoreCreateOnly(t *testing.T) {
	l := newJobLab(t)
	d, err := connect(context.Background(), sharedFlags{zone: "z", openbaoAddr: l.baoS.URL, openbaoRole: defaultRole,
		tokenFile: filepath.Join(l.dir, "token")}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	s := ssoStore{d.store}
	sec := storage.Secret{Data: map[string]string{"password": "one-time-canary"}}
	if err := s.Create(context.Background(), "kv/officina/handover/first-admin", sec); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(context.Background(), "kv/officina/handover/first-admin", sec); !errors.Is(err, sso.ErrExists) {
		t.Errorf("second create: %v, want sso.ErrExists", err)
	}
	if changed(nil) != 1 || changed(sso.ErrExists) != 0 {
		t.Error("changed counts wrongly")
	}
}

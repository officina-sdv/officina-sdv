// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/fakes"
)

type storageEnv struct {
	rgw     *fakes.RGW
	bao     *fakes.Bao
	args    []string
	baoCert string
}

func newStorageEnv(t *testing.T) *storageEnv {
	t.Helper()
	e := &storageEnv{rgw: fakes.NewRGW("AKIDRGWADMIN"), bao: fakes.NewBao("officina-handshake", "sa-token")}
	rs := httptest.NewServer(e.rgw)
	bs := httptest.NewTLSServer(e.bao)
	t.Cleanup(rs.Close)
	t.Cleanup(bs.Close)
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	creds := filepath.Join(dir, "rgw-admin")
	if err := os.Mkdir(creds, 0o700); err != nil {
		t.Fatal(err)
	}
	write("rgw-admin/AccessKey", "AKIDRGWADMIN\n")
	write("rgw-admin/SecretKey", "admin-secret\n")
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bs.Certificate().Raw}))
	e.baoCert = write("openbao-ca.crt", certPEM)
	e.args = []string{"storage",
		"--rgw-endpoint", rs.URL, "--rgw-credentials", creds,
		"--openbao-addr", bs.URL, "--openbao-ca", e.baoCert,
		"--token-file", write("token", "sa-token\n"),
		"--issuer-ca", write("cluster-ca.crt", certPEM),
		"--retention-days", "1095", "--conformance-enabled",
	}
	return e
}

func (e *storageEnv) run(extra ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), append(append([]string{}, e.args...), extra...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestStorageCommandIsIdempotent(t *testing.T) {
	e := newStorageEnv(t)
	code, out, errOut := e.run()
	if code != 0 || !strings.HasPrefix(out, "changes: ") || out == "changes: 0\n" {
		t.Fatalf("first run: exit %d, %q, %s", code, out, errOut)
	}
	if e.bao.Data["officina/rgw/audit-collector"]["accessKeyId"] == "" || e.bao.Custom["officina/rgw/audit-collector"]["rotatedAt"] == "" {
		t.Error("the collector key was not written with rotatedAt")
	}
	if len(e.rgw.Roles) != 5 {
		t.Errorf("roles %d", len(e.rgw.Roles))
	}
	for _, p := range e.rgw.Providers {
		if len(p[2]) != 1 || len(p[2][0]) != 40 {
			t.Errorf("issuer thumbprint %v", p[2])
		}
	}
	if strings.Contains(out+errOut, "admin-secret") || strings.Contains(out+errOut, "fake-secret") {
		t.Error("a key was printed")
	}
	code, out, _ = e.run()
	if code != 0 || out != "changes: 0\n" {
		t.Errorf("second run: exit %d, %q", code, out)
	}
}

// The administration user's key read from Rook's Secret through the
// Kubernetes API with the job's own token.
func TestStorageCommandReadsTheAdminKeyFromItsSecret(t *testing.T) {
	e := newStorageEnv(t)
	var auth []string
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/api/v1/namespaces/rook-ceph/secrets/rook-ceph-object-user-officina-officina-rgw-admin":
			_, _ = w.Write([]byte(`{"data": {"AccessKey": "` + base64.StdEncoding.EncodeToString([]byte("AKIDRGWADMIN")) +
				`", "SecretKey": "` + base64.StdEncoding.EncodeToString([]byte("admin-secret")) + `"}}`))
		case "/api/v1/namespaces/rook-ceph/secrets/empty":
			_, _ = w.Write([]byte(`{"data": {}}`))
		case "/api/v1/namespaces/rook-ceph/secrets/garbled":
			_, _ = w.Write([]byte(`not json`))
		default:
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}))
	defer api.Close()
	ca := filepath.Join(t.TempDir(), "api-ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	extra := []string{"--api-server", api.URL, "--issuer-ca", ca}
	code, out, errOut := e.run(append(extra, "--rgw-credentials", "secret:rook-ceph/rook-ceph-object-user-officina-officina-rgw-admin")...)
	if code != 0 || out == "changes: 0\n" {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	if len(auth) != 1 || auth[0] != "Bearer sa-token" {
		t.Errorf("API calls %v", auth)
	}
	for _, ref := range []string{"secret:rook-ceph/other", "secret:rook-ceph/empty", "secret:rook-ceph/garbled", "secret:no-name", "secret:/x"} {
		if code, _, _ := e.run(append(extra, "--rgw-credentials", ref)...); code != 1 {
			t.Errorf("%s: exit %d", ref, code)
		}
	}
	if code, _, _ := e.run("--rgw-credentials", "secret:rook-ceph/x", "--api-server", "http://127.0.0.1:1"); code != 1 {
		t.Errorf("unreachable API: exit %d", code)
	}
}

func TestStorageCommandRefusals(t *testing.T) {
	e := newStorageEnv(t)
	for name, args := range map[string][]string{
		"no command":      {},
		"unknown command": {"rotate-everything"},
		"no endpoint":     {"storage", "--rgw-credentials", "x", "--openbao-addr", "y", "--retention-days", "1"},
		"no retention":    {"storage", "--rgw-endpoint", "a", "--rgw-credentials", "x", "--openbao-addr", "y"},
		"bad flag":        {"storage", "--no-such-flag"},
	} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, &out, &errOut); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	// Wrong login, missing files and a store that refuses the run all exit 1.
	e.bao.JWT = "another-token"
	if code, out, errOut := e.run(); code != 1 || !strings.Contains(errOut, "403") || out != "changes: 0\n" {
		t.Errorf("refused login: exit %d %q %s", code, out, errOut)
	}
	for _, flag := range []string{"--rgw-credentials", "--token-file", "--issuer-ca", "--openbao-ca"} {
		if code, _, _ := e.run(flag, filepath.Join(t.TempDir(), "absent")); code != 1 {
			t.Errorf("%s absent: exit %d", flag, code)
		}
	}
	notPEM := filepath.Join(t.TempDir(), "x.crt")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--issuer-ca", "--openbao-ca"} {
		if code, _, _ := e.run(flag, notPEM); code != 1 {
			t.Errorf("%s not PEM: exit %d", flag, code)
		}
	}
	creds := t.TempDir()
	if err := os.WriteFile(filepath.Join(creds, "AccessKey"), []byte("AKID"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := e.run("--rgw-credentials", creds); code != 1 || !strings.Contains(errOut, "secret key cannot be read") {
		t.Errorf("no secret key: exit %d %s", code, errOut)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/internal/cephreadiness"
)

func TestReadinessCommandRefusal(t *testing.T) {
	for _, command := range []string{"ceph-observe", "ceph-guard"} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), []string{command, "--config", "/missing/observer.json"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "configuration unavailable") {
			t.Fatalf("%s code=%d output=%s", command, code, errOut.String())
		}
		if out.Len() != 0 {
			t.Fatal("unexpected output")
		}
	}
	for _, args := range [][]string{{"--unknown"}, {"extra"}, {"--config", ""}, {"--api-server", "http://plain"}} {
		if _, err := parseReadiness(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
func TestReadinessPackaging(t *testing.T) {
	b, err := os.ReadFile("Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "COPY internal/cephreadiness/ internal/cephreadiness/") {
		t.Fatal("observer core absent from build context")
	}
	if !strings.Contains(string(b), "USER 65532:65532") {
		t.Fatal("nonroot image identity changed")
	}
}

func TestReadinessGuardCommand(t *testing.T) {
	root := "../../conformance/fixtures/ceph-readiness-order/testdata"
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, read("config"), 0600); err != nil {
		t.Fatal(err)
	}
	var cluster map[string]any
	var receipt cephreadiness.Receipt
	if err := json.Unmarshal(read("cluster"), &cluster); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(read("receipt"), &receipt); err != nil {
		t.Fatal(err)
	}
	receipt.StartedAt = time.Now().Unix() - 2
	receipt.CompletedAt = receipt.StartedAt + 1
	r, err := cephreadiness.EncodeScalars(receipt)
	if err != nil {
		t.Fatal(err)
	}
	cluster["metadata"].(map[string]any)["annotations"] = r
	clusterData, err := json.Marshal(cluster)
	if err != nil {
		t.Fatal(err)
	}
	deny := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing client identity")
		}
		if deny {
			http.Error(w, "private-canary", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case cephreadiness.ClusterPath:
			_, _ = w.Write(clusterData)
		case cephreadiness.StorePath("officina"):
			_, _ = w.Write(read("store"))
		case "/apis/apps/v1/namespaces/rook-ceph/deployments":
			_, _ = w.Write(read("deployments"))
		default:
			t.Errorf("unexpected request %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("test-token"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"ceph-guard", "--config", cfgPath, "--api-server", server.URL, "--ca-file", ca, "--token-file", token}
	var out, errOut bytes.Buffer
	if code := run(context.Background(), args, &out, &errOut); code != 0 || !strings.Contains(out.String(), "AUTH_INSECURE_KEYS_ALLOWED") {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	sf := storageFlags{readinessConfig: cfgPath, issuerCA: ca, apiServer: server.URL, tokenFile: token}
	guard, err := storageReadinessGuard(sf)
	if err != nil {
		t.Fatal(err)
	}
	if err := guard(context.Background()); err != nil {
		t.Fatal(err)
	}
	guarded := &http.Client{}
	guardStorageClient(guarded, guard)
	if _, ok := guarded.Transport.(storageGuardTransport); !ok {
		t.Fatal("storage client not guarded")
	}
	deny = true
	if err := guard(context.Background()); err == nil {
		t.Fatal("guard ignored API denial")
	}
	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), args, &out, &errOut); code != 1 || strings.Contains(errOut.String(), "private-canary") {
		t.Fatalf("code=%d err=%s", code, errOut.String())
	}
	deny = false
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	args[0] = "ceph-observe"
	args = append(args, "--mon-file", "/missing/mon")
	out.Reset()
	errOut.Reset()
	if code := run(ctx, args, &out, &errOut); code != 0 || !strings.Contains(out.String(), "not renewed") {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	for _, bad := range []string{`{}`, `{"policy":{"Enabled":false}}`, `{`} {
		if err := os.WriteFile(cfgPath, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if code := run(context.Background(), args, &out, &errOut); code != 1 {
			t.Fatal(fmt.Sprint("invalid config code=", code))
		}
	}
}

func TestStorageGuardConfigurationRefusals(t *testing.T) {
	f := storageFlags{readinessConfig: "/missing/config"}
	if _, err := storageReadinessGuard(f); err == nil {
		t.Fatal("missing config accepted")
	}
	f.readinessConfig = filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(f.readinessConfig, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := storageReadinessGuard(f); err == nil {
		t.Fatal("invalid config accepted")
	}
	data, err := os.ReadFile("../../conformance/fixtures/ceph-readiness-order/testdata/config.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.readinessConfig, data, 0600); err != nil {
		t.Fatal(err)
	}
	f.issuerCA = "/missing/trust"
	if _, err := storageReadinessGuard(f); err == nil {
		t.Fatal("missing API trust accepted")
	}
}

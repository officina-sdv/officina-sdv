// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoundedAPI(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	mode := "ok"
	calls := 0
	wantToken := "fixture-token"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			t.Error("token missing")
		}
		switch mode {
		case "deny":
			http.Error(w, "private-canary", http.StatusForbidden)
		case "overflow":
			fmt.Fprint(w, strings.Repeat("x", MaxOutputBytes+1))
		case "redirect":
			http.Redirect(w, r, "https://invalid.example/", http.StatusFound)
		default:
			if r.Method == "PATCH" && r.Header.Get("Content-Type") != "application/json-patch+json" {
				t.Error("patch media type")
			}
			fmt.Fprint(w, `{"ok":true}`)
		}
	}))
	defer server.Close()
	client := &HTTPAPI{BaseURL: server.URL, Client: server.Client(), TokenFile: token}
	for _, path := range []string{ClusterPath, StorePath("officina"), DeploymentsPath} {
		if _, err := client.Get(context.Background(), path); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.Patch(context.Background(), ClusterPath, []byte(`[]`)); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"deny", "overflow", "redirect"} {
		mode = m
		if _, err := client.Get(context.Background(), ClusterPath); err == nil || strings.Contains(err.Error(), "private-canary") {
			t.Fatalf("%s: %v", m, err)
		}
	}
	before := calls
	for _, path := range []string{"/api/v1/secrets", "//evil.example/", "/api/v1/namespaces/rook-ceph/secrets/key"} {
		if _, err := client.Get(context.Background(), path); err == nil {
			t.Fatal("accepted path")
		}
	}
	if err := client.Patch(context.Background(), StorePath("officina"), []byte(`[]`)); err == nil {
		t.Fatal("accepted patch target")
	}
	if calls != before {
		t.Fatal("forbidden request sent")
	}
	if err := os.WriteFile(token, []byte("rotated-token"), 0600); err != nil {
		t.Fatal(err)
	}
	wantToken = "rotated-token"
	mode = "deny"
	if _, err := client.Get(context.Background(), ClusterPath); err == nil {
		t.Fatal("denial ignored")
	}
}

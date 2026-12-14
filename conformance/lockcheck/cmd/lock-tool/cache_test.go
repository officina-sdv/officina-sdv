// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstallCache covers the download cache that CI restores between runs:
// a cached download is used only when its SHA-256 matches the lock, so a
// stale or tampered cache never installs anything the lock does not record.
func TestInstallCache(t *testing.T) {
	archive := tarGz(t, "kyverno", []byte("#!/bin/sh\necho kyverno\n"))
	downloads := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/kyverno.tar.gz" {
			http.NotFound(w, r)
			return
		}
		downloads++
		_, _ = w.Write(archive)
	}))
	defer srv.Close()
	lock := writeLock(t, entryYAML("kyverno-cli", "v1.19.2", srv.URL+"/kyverno.tar.gz", "sha256:"+sha256Hex(archive)))
	cache := t.TempDir()
	install := func() {
		t.Helper()
		bin := t.TempDir()
		var out, errb bytes.Buffer
		if rc := run([]string{"--install", "kyverno-cli", "--bin", bin, "--cache", cache, "--lock", lock}, &out, &errb); rc != 0 {
			t.Fatalf("install: exit %d: %s", rc, errb.String())
		}
		if got, err := os.ReadFile(filepath.Join(bin, "kyverno")); err != nil || !strings.Contains(string(got), "echo kyverno") {
			t.Fatalf("installed executable: %q %v", got, err)
		}
	}

	install()
	if downloads != 1 {
		t.Fatalf("first install: %d downloads, want 1", downloads)
	}
	install()
	if downloads != 1 {
		t.Fatalf("second install with a matching cache: %d downloads, want 1", downloads)
	}

	// A tampered cache entry is not used: the archive is downloaded again,
	// verified and the cache entry replaced.
	cached, err := filepath.Glob(filepath.Join(cache, "*"))
	if err != nil || len(cached) == 0 {
		t.Fatalf("no cache entry written: %v", err)
	}
	for _, p := range cached {
		if err := os.WriteFile(p, []byte("tampered"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	install()
	if downloads != 2 {
		t.Fatalf("install with a tampered cache: %d downloads, want 2", downloads)
	}
	for _, p := range cached {
		if got, _ := os.ReadFile(p); string(got) == "tampered" {
			t.Errorf("tampered cache entry %s was kept", p)
		}
	}

	// Without --cache nothing is cached.
	bin := t.TempDir()
	var out, errb bytes.Buffer
	if rc := run([]string{"--install", "kyverno-cli", "--bin", bin, "--lock", lock}, &out, &errb); rc != 0 {
		t.Fatalf("install without cache: exit %d: %s", rc, errb.String())
	}
	if downloads != 3 {
		t.Fatalf("install without --cache: %d downloads, want 3", downloads)
	}
}

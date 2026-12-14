// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func chartEntryYAML(name, chart, version, source, digest string) string {
	return fmt.Sprintf("  - name: %s\n    kind: chart\n    version: %s\n    source: %s\n    chart:\n      name: %s\n      images: []\n"+
		"    licence: Apache-2.0\n    stage: gitops\n    digest: %s\n", name, version, source, chart, digest)
}

func writeChart(t *testing.T, deps string) string {
	t.Helper()
	dir := t.TempDir()
	body := "apiVersion: v2\nname: parent\nversion: 0.1.0\n"
	if deps != "" {
		body += "dependencies:\n" + deps
	}
	if err := os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// chartRepo serves an index with one chart version whose archive URL is
// relative, and counts archive downloads.
func chartRepo(t *testing.T, archive []byte) (*httptest.Server, *int) {
	t.Helper()
	downloads := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repo/index.yaml":
			// A version published with and without a leading "v".
			fmt.Fprint(w, "apiVersion: v1\nentries:\n  upstream:\n    - version: v1.2.3\n      urls: [charts/upstream-other.tgz]\n"+
				"    - version: 1.2.3\n      urls: [charts/upstream-1.2.3.tgz]\n    - version: 1.2.2\n      urls: [charts/upstream-1.2.2.tgz]\n")
		case "/repo/charts/upstream-other.tgz":
			_, _ = w.Write([]byte("another archive"))
		case "/repo/charts/upstream-1.2.3.tgz":
			downloads++
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &downloads
}

func TestChartDepsPlacesTheLockedArchive(t *testing.T) {
	archive := []byte("chart archive bytes")
	srv, downloads := chartRepo(t, archive)
	repo := srv.URL + "/repo"
	lock := writeLock(t, chartEntryYAML("upstream-chart", "upstream", "v1.2.3", repo+"/", "sha256:"+sha256Hex(archive)))
	chart := writeChart(t, "  - name: upstream\n    version: 1.2.3\n    repository: "+repo+"\n")
	stale := filepath.Join(chart, "charts", "upstream-1.2.2.tgz")
	if err := os.MkdirAll(filepath.Dir(stale), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(t.TempDir(), "cache")
	var out, errb bytes.Buffer
	if rc := run([]string{"--chart-deps", "--lock", lock, "--cache", cache, chart}, &out, &errb); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errb.String())
	}
	got, err := os.ReadFile(filepath.Join(chart, "charts", "upstream-1.2.3.tgz"))
	if err != nil || !bytes.Equal(got, archive) {
		t.Fatalf("placed archive: %q %v", got, err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("the archive of an earlier version was kept")
	}
	// The second run uses the cache.
	if rc := run([]string{"--chart-deps", "--lock", lock, "--cache", cache, chart}, &out, &errb); rc != 0 || *downloads != 1 {
		t.Errorf("cached run: exit %d, %d downloads", rc, *downloads)
	}
	// A chart without dependencies needs nothing.
	if rc := run([]string{"--chart-deps", "--lock", lock, writeChart(t, "")}, &out, &errb); rc != 0 {
		t.Errorf("no dependencies: exit %d", rc)
	}
}

func TestChartDepsRefusals(t *testing.T) {
	archive := []byte("chart archive bytes")
	srv, _ := chartRepo(t, archive)
	repo := srv.URL + "/repo"
	dep := "  - name: upstream\n    version: 1.2.3\n    repository: " + repo + "\n"
	cases := map[string]struct {
		lock, deps, want string
	}{
		"not in the lock":     {chartEntryYAML("other", "other", "1.2.3", repo, "sha256:"+sha256Hex(archive)), dep, "not in the component lock"},
		"another version":     {chartEntryYAML("upstream", "upstream", "1.2.4", repo, "sha256:"+sha256Hex(archive)), dep, "not in the component lock"},
		"another repository":  {chartEntryYAML("upstream", "upstream", "1.2.3", "https://example.invalid", "sha256:"+sha256Hex(archive)), dep, "not in the component lock"},
		"digest mismatch":     {chartEntryYAML("upstream", "upstream", "1.2.3", repo, "sha256:"+strings.Repeat("a", 64)), dep, "the lock records"},
		"no digest":           {chartEntryYAML("upstream", "upstream", "1.2.3", repo, "none"), dep, "no sha256 digest"},
		"version not indexed": {chartEntryYAML("upstream", "upstream", "9.9.9", repo, "sha256:"+sha256Hex(archive)), "  - name: upstream\n    version: 9.9.9\n    repository: " + repo + "\n", "has no upstream 9.9.9"},
	}
	for name, c := range cases {
		lock := writeLock(t, c.lock)
		var out, errb bytes.Buffer
		if rc := run([]string{"--chart-deps", "--lock", lock, "--cache", t.TempDir(), writeChart(t, c.deps)}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), c.want) {
			t.Errorf("%s: exit %d, %s", name, rc, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if rc := run([]string{"--chart-deps"}, &out, &errb); rc != 2 {
		t.Errorf("no chart: exit %d", rc)
	}
	if rc := run([]string{"--chart-deps", t.TempDir()}, &out, &errb); rc != 1 {
		t.Errorf("no Chart.yaml: exit %d", rc)
	}
	if rc := run([]string{"--chart-deps", "--lock", filepath.Join(t.TempDir(), "absent"), writeChart(t, dep)}, &out, &errb); rc != 1 {
		t.Errorf("no lock: exit %d", rc)
	}
}

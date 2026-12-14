// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// indexHarbor serves one multi-platform index and its children: Harbor
// reports the index as the worst of its children.
type indexHarbor struct {
	children map[string]map[string]string // digest -> os, architecture
	status   map[string]string            // digest -> scan status
	vulns    map[string][]map[string]string
	scans    []string // digests whose scan was requested
}

const (
	indexDigest   = "sha256:1111"
	amd64Digest   = "sha256:2222"
	loong64Digest = "sha256:3333"
)

func newIndexHarbor() *indexHarbor {
	return &indexHarbor{
		children: map[string]map[string]string{
			loong64Digest: {"os": "linux", "architecture": "loong64"},
			amd64Digest:   {"os": "linux", "architecture": "amd64"},
		},
		status: map[string]string{indexDigest: "Success", amd64Digest: "Success", loong64Digest: "Success"},
		vulns: map[string][]map[string]string{
			indexDigest:   {{"id": "CVE-2026-13221", "package": "perl-base", "severity": "Critical"}},
			loong64Digest: {{"id": "CVE-2026-13221", "package": "perl-base", "severity": "Critical"}},
			amd64Digest:   {{"id": "CVE-2026-1000", "package": "libc6", "severity": "High"}},
		},
	}
}

func (h *indexHarbor) serve(w http.ResponseWriter, r *http.Request) {
	path := r.URL.EscapedPath()
	write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	for _, d := range []string{indexDigest, amd64Digest, loong64Digest} {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/artifacts/"+d+"/scan"): //nolint:misspell // registry API path
			h.scans = append(h.scans, d)
			if d == indexDigest {
				// Harbor fails on the index's attestation manifests,
				// which its scanner does not support.
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			return
		case strings.HasSuffix(path, "/artifacts/"+d+"/additions/vulnerabilities"): //nolint:misspell // registry API path
			write(map[string]any{"application/vnd.security.vulnerability.report; version=1.1": map[string]any{"vulnerabilities": h.vulns[d]}})
			return
		case strings.HasSuffix(path, "/artifacts/"+d): //nolint:misspell // registry API path
			art := map[string]any{"scan_overview": map[string]any{
				"application/vnd.security.vulnerability.report; version=1.1": map[string]any{"scan_status": h.status[d]},
			}}
			if d == indexDigest {
				var refs []map[string]any
				for cd, p := range h.children {
					refs = append(refs, map[string]any{"child_digest": cd, "platform": p})
				}
				art["references"] = refs
			}
			write(art)
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

func indexClient(t *testing.T, h *indexHarbor) mirror.HarborClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(srv.Close)
	return mirror.HarborClient{URL: srv.URL, HTTP: srv.Client(),
		Credentials: func(context.Context) (string, string, error) { return "deployer", "p", nil }}
}

// For a multi-platform index the report is the one of the lab's platform
// (linux/amd64): a critical finding of another platform does not count, one
// of the lab's platform does, and the index's own (worst-child) report is
// never used.
func TestScanReportOfAnIndexIsTheLabPlatforms(t *testing.T) {
	h := newIndexHarbor()
	c := indexClient(t, h)
	ctx := context.Background()
	rep, err := c.ScanReport(ctx, "coredns/coredns", indexDigest)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != mirror.ScanSuccess || len(rep.Vulnerabilities) != 1 || rep.Vulnerabilities[0].ID != "CVE-2026-1000" {
		t.Errorf("report %+v, want the linux/amd64 child's", rep)
	}

	h.vulns[amd64Digest] = append(h.vulns[amd64Digest], map[string]string{"id": "CVE-2026-2000", "package": "openssl", "severity": "Critical"})
	rep, err = c.ScanReport(ctx, "coredns/coredns", indexDigest)
	if err != nil || len(rep.Vulnerabilities) != 2 {
		t.Errorf("report %+v %v, want the critical finding of linux/amd64", rep, err)
	}

	h.status[amd64Digest] = "Running"
	if rep, err := c.ScanReport(ctx, "coredns/coredns", indexDigest); err != nil || rep.Status != mirror.ScanRunning {
		t.Errorf("report %+v %v, want the running scan of linux/amd64", rep, err)
	}

	delete(h.children, amd64Digest)
	if _, err := c.ScanReport(ctx, "coredns/coredns", indexDigest); err == nil || !strings.Contains(err.Error(), "linux/amd64") {
		t.Errorf("index without linux/amd64: %v, want an error naming the platform", err)
	}
}

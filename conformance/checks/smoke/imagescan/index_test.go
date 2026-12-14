// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package imagescan

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

const (
	coreDNSAMD64   = "sha256:2329f5f0e7e79fbe56dcdf11ecc4337ee2476bb251095bc275fe9461cb88a55b"
	coreDNSLoong64 = "sha256:d301e63cda950815103b2931aee50c743a6ca234cf5e82d2d54b9b82a0696a12"
)

// indexHarbor serves the locked CoreDNS index with two children; Harbor
// reports the index as the worst of them.
func indexHarbor(t *testing.T, children map[string]string, amd64Critical bool) *httptest.Server {
	t.Helper()
	scanned := now.Add(-2 * time.Hour).Format(time.RFC3339)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		p := r.URL.Path
		overview := map[string]any{reportMIME: map[string]string{"end_time": scanned}}
		switch {
		case p == "/api/v2.0/projects/officina-mirror":
			write(map[string]any{"metadata": map[string]string{"auto_scan": "true"}})
		case p == "/api/v2.0/projects/officina-integration":
			write(map[string]any{"metadata": map[string]string{"auto_scan": "true", "prevent_vul": "true", "severity": "critical"}})
		case p == "/api/v2.0/system/scanAll/schedule":
			write(map[string]any{"schedule": map[string]string{"type": "Daily", "cron": "0 0 0 * * *"}})
		case p == "/api/v2.0/projects/officina-mirror/repositories":
			write([]map[string]string{{"name": "officina-mirror/coredns/coredns"}})
		case strings.HasSuffix(p, "/artifacts"): //nolint:misspell // registry API path
			var refs []map[string]any
			for d, arch := range children {
				refs = append(refs, map[string]any{"child_digest": d, "platform": map[string]string{"os": "linux", "architecture": arch}})
			}
			write([]map[string]any{{"digest": coreDNSDigest, "scan_overview": overview, "references": refs}})
		case strings.HasSuffix(p, "/additions/vulnerabilities"):
			vulns := []map[string]string{{"id": "CVE-2026-0001", "severity": "High"}}
			if strings.Contains(p, coreDNSDigest) || strings.Contains(p, coreDNSLoong64) || (amd64Critical && strings.Contains(p, coreDNSAMD64)) {
				vulns = append(vulns, map[string]string{"id": "CVE-2026-13221", "severity": "Critical"})
			}
			write(map[string]any{reportMIME: map[string]any{"vulnerabilities": vulns}})
		case strings.Contains(p, "/artifacts/"): //nolint:misspell // registry API path
			write(map[string]any{"scan_overview": overview})
		default:
			http.NotFound(w, r)
		}
	}))
}

// For a mirrored multi-platform index the check reads the scan of its
// linux/amd64 image, as the promotion gate does: a critical finding of
// another platform is not reported, one of linux/amd64 is, and an index
// without linux/amd64 fails.
func TestIndexIsCheckedOnTheLabPlatform(t *testing.T) {
	both := map[string]string{coreDNSAMD64: "amd64", coreDNSLoong64: "loong64"}

	srv := indexHarbor(t, both, false)
	rep := evaluate(t, HarborSource{H: &labkit.Harbor{URL: srv.URL}}, input(t))
	srv.Close()
	if rep.Verdict != checks.Pass {
		t.Errorf("only loong64 has the critical finding: verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if imgs := rep.Details["images"].([]Image); len(imgs) != 1 || imgs[0].Digest != coreDNSDigest || len(imgs[0].Critical) != 0 {
		t.Errorf("images %+v, want the index digest with no critical finding", imgs)
	}

	srv = indexHarbor(t, both, true)
	rep = evaluate(t, HarborSource{H: &labkit.Harbor{URL: srv.URL}}, input(t))
	srv.Close()
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "CVE-2026-13221") {
		t.Errorf("linux/amd64 has the critical finding: verdict %s: %v", rep.Verdict, rep.Observations)
	}

	srv = indexHarbor(t, map[string]string{coreDNSLoong64: "loong64"}, false)
	rep = evaluate(t, HarborSource{H: &labkit.Harbor{URL: srv.URL}}, input(t))
	srv.Close()
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "linux/amd64") {
		t.Errorf("index without linux/amd64: verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

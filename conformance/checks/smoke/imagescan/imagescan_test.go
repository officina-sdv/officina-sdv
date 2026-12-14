// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package imagescan

import (
	"context"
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
	repoRoot      = "../../../.."
	argocdDigest  = "sha256:8e5cc5bb008df8a09dba439462e58c94c55b7735888d3ebde0c25fc05e4e5335"
	coreDNSDigest = "sha256:7efd3c635b03efd68c4e8398fc45f0d993d0e9ab016f72c1cefb0fd6d01aa286"
)

var now = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

func input(t *testing.T) Input {
	t.Helper()
	exc, err := labkit.LoadVulnerabilityExceptions(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := labkit.LoadLock(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	return Input{Exceptions: exc, Lock: lock, Now: now}
}

// harbor serves the registry API paths the check reads.
func harbor(t *testing.T, scanned time.Time, critical string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		p := r.URL.Path
		switch {
		case p == "/api/v2.0/projects/officina-mirror":
			write(map[string]any{"metadata": map[string]string{"auto_scan": "true"}})
		case p == "/api/v2.0/projects/officina-integration":
			write(map[string]any{"metadata": map[string]string{"auto_scan": "true", "prevent_vul": "true", "severity": "critical"}})
		case p == "/api/v2.0/system/scanAll/schedule":
			write(map[string]any{"schedule": map[string]string{"type": "Daily", "cron": "0 0 0 * * *"}})
		case p == "/api/v2.0/projects/officina-mirror/repositories":
			write([]map[string]string{{"name": "officina-mirror/argoproj/argocd"}, {"name": "officina-mirror/coredns/coredns"}})
		case strings.HasSuffix(p, "/artifacts"): //nolint:misspell // registry API path
			d := coreDNSDigest
			if strings.Contains(r.URL.EscapedPath(), "argocd") {
				d = argocdDigest
			}
			write([]map[string]any{{"digest": d, "scan_overview": map[string]any{reportMIME: map[string]string{"end_time": scanned.Format(time.RFC3339)}}}})
		case strings.HasSuffix(p, "/additions/vulnerabilities"):
			vulns := []map[string]string{{"id": "CVE-2026-0001", "severity": "High"}}
			if strings.Contains(p, argocdDigest) {
				vulns = append(vulns, map[string]string{"id": critical, "severity": "Critical"})
			}
			write(map[string]any{reportMIME: map[string]any{"vulnerabilities": vulns}})
		default:
			http.NotFound(w, r)
		}
	}))
}

func evaluate(t *testing.T, src Source, in Input) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), src, in)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestScannedRegistryPasses(t *testing.T) {
	srv := harbor(t, now.Add(-2*time.Hour), "CVE-2025-68121")
	defer srv.Close()
	rep := evaluate(t, HarborSource{H: &labkit.Harbor{URL: srv.URL}}, input(t))
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	imgs := rep.Details["images"].([]Image)
	if len(imgs) != 2 {
		t.Fatalf("images = %+v", imgs)
	}
	for _, i := range imgs {
		if i.Digest == argocdDigest && (len(i.Excepted) != 1 || i.Excepted[0] != "CVE-2025-68121") {
			t.Errorf("argocd image = %+v", i)
		}
	}
}

func TestScanFailures(t *testing.T) {
	t.Run("unexcepted critical", func(t *testing.T) {
		srv := harbor(t, now.Add(-time.Hour), "CVE-2026-9999")
		defer srv.Close()
		rep := evaluate(t, HarborSource{H: &labkit.Harbor{URL: srv.URL}}, input(t))
		if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "CVE-2026-9999 without an exception") {
			t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
		}
	})
	t.Run("stale scan", func(t *testing.T) {
		srv := harbor(t, now.Add(-27*time.Hour), "CVE-2025-68121")
		defer srv.Close()
		rep := evaluate(t, HarborSource{H: &labkit.Harbor{URL: srv.URL}}, input(t))
		if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "last scanned 27h0m0s ago") {
			t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
		}
	})
	t.Run("expired exception", func(t *testing.T) {
		srv := harbor(t, now.Add(5*365*24*time.Hour-time.Hour), "CVE-2025-68121")
		defer srv.Close()
		in := input(t)
		in.Now = now.Add(5 * 365 * 24 * time.Hour)
		rep := evaluate(t, HarborSource{H: &labkit.Harbor{URL: srv.URL}}, in)
		if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "has expired") {
			t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
		}
	})
	t.Run("settings", func(t *testing.T) {
		rep := evaluate(t, fakeSource{}, input(t))
		obs := strings.Join(rep.Observations, "\n")
		for _, want := range []string{"officina-mirror does not scan on push", "does not prevent pulls", "want daily", "has no scan report"} {
			if !strings.Contains(obs, want) {
				t.Errorf("observations %v do not mention %q", rep.Observations, want)
			}
		}
	})
}

type fakeSource struct{}

func (fakeSource) Project(_ context.Context, name string) (Project, error) {
	return Project{Name: name}, nil
}
func (fakeSource) Schedule(context.Context) (string, string, error) {
	return "Hourly", "0 0 * * * *", nil
}
func (fakeSource) MirroredArtefacts(context.Context) ([]Artefact, error) {
	return []Artefact{{Repository: "x", Digest: coreDNSDigest}}, nil
}

func TestDailySchedule(t *testing.T) {
	for _, c := range []struct {
		kind, cron string
		want       bool
	}{{"Daily", "", true}, {"Custom", "0 30 2 * * *", true}, {"Custom", "0 0 */6 * * *", false}, {"Weekly", "0 0 0 * * 0", false}} {
		if got := daily(c.kind, c.cron); got != c.want {
			t.Errorf("daily(%q, %q) = %t", c.kind, c.cron, got)
		}
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{RepoRoot: repoRoot}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

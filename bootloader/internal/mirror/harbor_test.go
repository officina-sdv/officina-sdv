// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// apiHarbor is an in-process Harbor API v2.0 with projects, robots, scans,
// the scan-all schedule and the CVE allowlist.
type apiHarbor struct {
	mu        sync.Mutex
	projects  map[string]map[string]string
	robots    []map[string]any
	scans     []string
	schedule  map[string]string
	allowlist []string
	status    string
	paths     []string
	// scanConflict answers a scan request with 409, as Harbor does while a
	// scan of the artefact runs (scan on push).
	scanConflict bool
}

func newAPIHarbor(t *testing.T) (*apiHarbor, mirror.HarborClient) {
	t.Helper()
	h := &apiHarbor{projects: map[string]map[string]string{}, status: "Success"}
	srv := httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(srv.Close)
	return h, mirror.HarborClient{
		URL:  srv.URL,
		HTTP: srv.Client(),
		Credentials: func(context.Context) (string, string, error) {
			return "deployer", "configuration-password", nil
		},
		RobotName: "officina-bootloader-run1",
	}
}

func (h *apiHarbor) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if u, p, ok := r.BasicAuth(); !ok || u != "deployer" || p != "configuration-password" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v2.0/")
	h.paths = append(h.paths, r.Method+" "+path)
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	write := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	art := "projects/officina-mirror/repositories/library%252Fdebian/artifacts/sha256:aa" //nolint:misspell // Harbor API path
	switch {
	case r.Method == http.MethodHead && path == "projects":
		if _, ok := h.projects[r.URL.Query().Get("project_name")]; !ok {
			w.WriteHeader(http.StatusNotFound)
		}
	case r.Method == http.MethodPost && path == "projects":
		meta := map[string]string{}
		for k, v := range body["metadata"].(map[string]any) {
			meta[k] = v.(string)
		}
		h.projects[body["project_name"].(string)] = meta
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPut && strings.HasPrefix(path, "projects/"):
		meta := map[string]string{}
		for k, v := range body["metadata"].(map[string]any) {
			meta[k] = v.(string)
		}
		h.projects[strings.TrimPrefix(path, "projects/")] = meta
	case r.Method == http.MethodPost && path == "robots":
		h.robots = append(h.robots, body)
		w.WriteHeader(http.StatusCreated)
		write(map[string]any{"name": "robot$officina-mirror+" + body["name"].(string), "secret": "s3cret", "expires_at": 1793448000})
	case r.Method == http.MethodPost && path == art+"/scan":
		h.scans = append(h.scans, path)
		if h.scanConflict {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	case r.Method == http.MethodGet && path == art:
		write(map[string]any{"scan_overview": map[string]any{
			"application/vnd.security.vulnerability.report; version=1.1": map[string]any{"scan_status": h.status},
		}})
	case r.Method == http.MethodGet && path == art+"/additions/vulnerabilities":
		write(map[string]any{"application/vnd.security.vulnerability.report; version=1.1": map[string]any{
			"vulnerabilities": []map[string]string{{"id": "CVE-2026-1", "package": "libc", "severity": "Critical"}},
		}})
	case path == "system/scanAll/schedule":
		switch r.Method {
		case http.MethodGet:
			if h.schedule == nil {
				write(map[string]any{})
				return
			}
			write(map[string]any{"schedule": h.schedule})
		default:
			s := body["schedule"].(map[string]any)
			h.schedule = map[string]string{"type": s["type"].(string), "cron": s["cron"].(string)}
		}
	case r.Method == http.MethodPut && path == "system/CVEAllowlist":
		h.allowlist = nil
		for _, it := range body["items"].([]any) {
			h.allowlist = append(h.allowlist, it.(map[string]any)["cve_id"].(string))
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestHarborClientConfiguresTheProjects(t *testing.T) {
	h, c := newAPIHarbor(t)
	ctx := context.Background()
	if err := c.EnsureProject(ctx, mirror.Project{Name: "officina-mirror", Public: true, AutoScan: true}); err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureProject(ctx, mirror.Project{Name: "officina-integration", AutoScan: true, PreventSeverity: "critical"}); err != nil {
		t.Fatal(err)
	}
	// A second run updates the settings in place.
	if err := c.EnsureProject(ctx, mirror.Project{Name: "officina-mirror", Public: true, AutoScan: true}); err != nil {
		t.Fatal(err)
	}
	if m := h.projects["officina-mirror"]; m["public"] != "true" || m["auto_scan"] != "true" || m["prevent_vul"] != "false" {
		t.Errorf("officina-mirror %v", m)
	}
	if m := h.projects["officina-integration"]; m["public"] != "false" || m["prevent_vul"] != "true" || m["severity"] != "critical" {
		t.Errorf("officina-integration %v", m)
	}

	if err := c.SetScanAllSchedule(ctx, mirror.ScanAllSchedule); err != nil {
		t.Fatal(err)
	}
	if err := c.SetScanAllSchedule(ctx, mirror.ScanAllSchedule); err != nil {
		t.Fatal(err)
	}
	if h.schedule["cron"] != "0 0 2 * * *" || h.schedule["type"] != "Custom" {
		t.Errorf("schedule %v", h.schedule)
	}
	if err := c.SetCVEAllowlist(ctx, []string{"CVE-2026-1", "CVE-2026-2"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.allowlist, []string{"CVE-2026-1", "CVE-2026-2"}) {
		t.Errorf("allowlist %v", h.allowlist)
	}
}

func TestHarborClientRobotAndScan(t *testing.T) {
	h, c := newAPIHarbor(t)
	ctx := context.Background()
	r, err := c.CreateRobot(ctx, lock.MirrorProject, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "robot$officina-mirror+officina-bootloader-run1" || r.Secret != "s3cret" || r.ExpiresAt.IsZero() {
		t.Errorf("robot %+v", r)
	}
	if d := h.robots[0]["duration"]; d != float64(1) {
		t.Errorf("robot duration %v days, want 1", d)
	}
	perms := h.robots[0]["permissions"].([]any)[0].(map[string]any)
	if perms["namespace"] != lock.MirrorProject {
		t.Errorf("robot permissions %v", perms)
	}

	if err := c.Scan(ctx, "library/debian", "sha256:aa"); err != nil {
		t.Fatal(err)
	}
	rep, err := c.ScanReport(ctx, "library/debian", "sha256:aa")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != mirror.ScanSuccess || len(rep.Vulnerabilities) != 1 || rep.Vulnerabilities[0].ID != "CVE-2026-1" {
		t.Errorf("report %+v", rep)
	}
	h.status = "Running"
	if rep, err := c.ScanReport(ctx, "library/debian", "sha256:aa"); err != nil || rep.Status != mirror.ScanRunning || len(rep.Vulnerabilities) != 0 {
		t.Errorf("running report %+v %v", rep, err)
	}
	if _, err := c.ScanReport(ctx, "library/other", "sha256:aa"); err == nil || strings.Contains(err.Error(), "configuration-password") {
		t.Errorf("missing artefact: %v", err)
	}
}

func TestHarborAllowlistSkipsTestOnlyEntries(t *testing.T) {
	l, err := lock.Load("../../../charts/officina-sdv/components.lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	exc, err := lock.ParseVulnerabilityExceptions([]byte(`apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: VulnerabilityExceptions
exceptions:
  - vulnerability: CVE-2026-10001
    components: [image-scan-fixture]
    reason: Known-vulnerable fixture image of the conformance tests.
    expires: "2026-12-31"
    approver: Officina SDV maintainers
  - vulnerability: CVE-2026-10002
    components: [harbor-core, image-scan-fixture]
    reason: The affected code path is not reachable in the lab.
    expires: "2026-12-31"
    approver: Officina SDV maintainers
  - vulnerability: CVE-2026-10003
    components: [harbor-core]
    reason: An exception that has already expired.
    expires: "2026-10-01"
    approver: Officina SDV maintainers
`))
	if err != nil {
		t.Fatal(err)
	}
	got := mirror.HarborAllowlist(exc, l, today)
	if !slices.Equal(got, []string{"CVE-2026-10002"}) {
		t.Errorf("allowlist %v, want only CVE-2026-10002", got)
	}
}

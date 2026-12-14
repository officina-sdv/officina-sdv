// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

// ScanAllSchedule is Harbor's daily scan of every artefact, at 02:00.
const ScanAllSchedule = "0 0 2 * * *"

// HarborClient is a minimal client of Harbor's API v2.0. Errors carry the
// method, the path and the status, never a request body.
type HarborClient struct {
	// URL is Harbor's base URL, for example https://harbor.<zone>.
	URL  string
	HTTP *http.Client
	// Credentials returns the account the deployer configures Harbor with.
	Credentials func(ctx context.Context) (user, password string, err error)
	// Unauthorized, when set, is asked once per call when Harbor answers
	// 401 to the password Credentials returned. It reports whether the call
	// is to be sent again with what Credentials returns now, or the error
	// that ends the call.
	Unauthorized func(ctx context.Context, password string) (again bool, err error)
	// RobotName is the name of the run's robot account.
	RobotName string
	// RetryWait is the pause before an idempotent call that failed without
	// a response is sent again; zero means two seconds.
	RetryWait time.Duration
}

// harborAttempts is how often an idempotent call that fails without a
// response is sent in all.
const harborAttempts = 3

// idempotent reports whether sending a request again has no other effect:
// a POST creates a robot account or starts a scan and is never resent.
func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
		return true
	}
	return false
}

// Project is the configuration of a Harbor project.
type Project struct {
	Name string
	// Public allows anonymous pulls (inside the cluster).
	Public bool
	// AutoScan scans every artefact on push.
	AutoScan bool
	// PreventSeverity, when set, prevents pulls of artefacts with findings of
	// that severity or above.
	PreventSeverity string
}

func (h HarborClient) do(ctx context.Context, method, path string, body, out any) (int, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		payload = b
	}
	hc := h.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	wait := h.RetryWait
	if wait == 0 {
		wait = 2 * time.Second
	}
	// An idempotent call that fails without a response (Harbor closed a
	// reused connection: EOF) is sent again; a response is never retried.
	var resp *http.Response
	asked := false
	for attempt := 1; ; attempt++ {
		var rd io.Reader
		if payload != nil {
			rd = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(h.URL, "/")+"/api/v2.0/"+path, rd)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Accept", "application/json")
		if rd != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		used := ""
		if h.Credentials != nil {
			u, p, err := h.Credentials(ctx)
			if err != nil {
				return 0, err
			}
			req.SetBasicAuth(u, p)
			used = p
		}
		resp, err = hc.Do(req)
		if err == nil && resp.StatusCode == http.StatusUnauthorized && h.Credentials != nil && h.Unauthorized != nil && !asked {
			// Harbor did not act on a refused request, whatever its method:
			// it may be sent once more with other credentials.
			asked = true
			_ = resp.Body.Close()
			again, uerr := h.Unauthorized(ctx, used)
			if uerr != nil {
				return http.StatusUnauthorized, uerr
			}
			if again {
				attempt = 0
				continue
			}
			return http.StatusUnauthorized, fmt.Errorf("harbor %s %s: %d %s", method, path, http.StatusUnauthorized, http.StatusText(http.StatusUnauthorized))
		}
		if err == nil {
			break
		}
		if !idempotent(method) || attempt >= harborAttempts || ctx.Err() != nil {
			return 0, fmt.Errorf("harbor %s %s: %w", method, path, err)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return 0, fmt.Errorf("harbor %s %s: %w", method, path, err)
		case <-t.C:
		}
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("harbor %s %s: %d %s", method, path, resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("harbor %s %s: response: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

// Accepts reports whether Harbor accepts an account's password: it reads
// the account's own profile with it. An answer other than success or 401 is
// an error (Harbor is not ready), and decides nothing.
func (h HarborClient) Accepts(ctx context.Context, user, password string) (bool, error) {
	h.Credentials = func(context.Context) (string, string, error) { return user, password, nil }
	h.Unauthorized = nil
	status, err := h.do(ctx, http.MethodGet, "users/current", nil, nil)
	switch {
	case err == nil:
		return true, nil
	case status == http.StatusUnauthorized:
		return false, nil
	}
	return false, err
}

// artifactPath is the API path of an artefact; Harbor needs the repository
// name URL-encoded twice when it contains a slash.
func artifactPath(repository, digest string) string {
	repo := url.PathEscape(url.PathEscape(repository))
	return "projects/" + url.PathEscape(MirrorProjectName) + "/repositories/" + repo + "/artifacts/" + url.PathEscape(digest) //nolint:misspell // Harbor API path
}

// MirrorProjectName is the Harbor project of the lab mirror.
const MirrorProjectName = lock.MirrorProject

// IntegrationProjectName is the Harbor project where integrators publish
// their images.
const IntegrationProjectName = "officina-integration"

// CreateRobot implements Harbor: a project robot account that may push and
// pull in project, expiring after ttl (rounded up to whole days).
func (h HarborClient) CreateRobot(ctx context.Context, project string, ttl time.Duration) (Robot, error) {
	days := int((ttl + 24*time.Hour - 1) / (24 * time.Hour))
	name := h.RobotName
	if name == "" {
		name = "officina-bootloader"
	}
	body := map[string]any{
		"name": name, "level": "project", "duration": days,
		"description": "officina-bootloader push account of one run",
		"permissions": []map[string]any{{
			"kind": "project", "namespace": project,
			"access": []map[string]string{
				{"resource": "repository", "action": "push"},
				{"resource": "repository", "action": "pull"},
			},
		}},
	}
	var r struct {
		Name      string `json:"name"`
		Secret    string `json:"secret"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if _, err := h.do(ctx, http.MethodPost, "robots", body, &r); err != nil {
		return Robot{}, err
	}
	return Robot{Name: r.Name, Secret: r.Secret, ExpiresAt: time.Unix(r.ExpiresAt, 0).UTC()}, nil
}

// ReaderPrefix starts the name of every smoke suite's registry account.
const ReaderPrefix = "officina-smoke-"

// CreateReader creates the read-only system robot account of one run's
// smoke suite: the scan-all schedule, the settings of the mirror and
// integration projects and, in the mirror project, its repositories,
// artefacts, vulnerability reports, scans and accessories. The account
// holds each permission itself and does not rely on a project being
// public. It expires after one day, the shortest lifetime Harbor gives a
// robot. name must start with ReaderPrefix.
func (h HarborClient) CreateReader(ctx context.Context, name string) (Robot, error) {
	if !strings.HasPrefix(name, ReaderPrefix) {
		return Robot{}, fmt.Errorf("harbor: a reader's name must start with %s, not %q", ReaderPrefix, name)
	}
	access := func(pairs ...string) []map[string]string {
		out := make([]map[string]string, 0, len(pairs)/2)
		for i := 0; i+1 < len(pairs); i += 2 {
			out = append(out, map[string]string{"resource": pairs[i], "action": pairs[i+1]})
		}
		return out
	}
	body := map[string]any{
		"name": name, "level": "system", "duration": 1,
		"description": "officina-bootloader read-only account of one run's smoke suite",
		"permissions": []map[string]any{
			{"kind": "system", "namespace": "/", "access": access("scan-all", "read")},
			{"kind": "project", "namespace": MirrorProjectName, "access": access(
				"project", "read",
				"repository", "list", "repository", "pull",
				"artifact", "list", "artifact", "read", //nolint:misspell // Harbor resource name
				"artifact-addition", "read", //nolint:misspell // Harbor resource name
				"scan", "read", "accessory", "list")},
			{"kind": "project", "namespace": IntegrationProjectName, "access": access("project", "read")},
		},
	}
	var r struct {
		Name      string `json:"name"`
		Secret    string `json:"secret"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if _, err := h.do(ctx, http.MethodPost, "robots", body, &r); err != nil {
		return Robot{}, err
	}
	return Robot{Name: r.Name, Secret: r.Secret, ExpiresAt: time.Unix(r.ExpiresAt, 0).UTC()}, nil
}

// readerPage is how many system robots DeleteReaders reads at once. Every
// run removes the readers of earlier runs, so at most a few exist.
const readerPage = 100

// DeleteReaders deletes every smoke suite's registry account (system
// robots named with ReaderPrefix) and returns how many it deleted. Other
// robots stay.
func (h HarborClient) DeleteReaders(ctx context.Context) (int, error) {
	var robots []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	// Without a level query Harbor lists the system robots.
	if _, err := h.do(ctx, http.MethodGet, fmt.Sprintf("robots?page_size=%d", readerPage), nil, &robots); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range robots {
		if !strings.HasPrefix(strings.TrimPrefix(r.Name, "robot$"), ReaderPrefix) {
			continue
		}
		if _, err := h.do(ctx, http.MethodDelete, fmt.Sprintf("robots/%d", r.ID), nil, nil); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// LabPlatformOS and LabPlatformArch are the platform of the lab's nodes; the
// gate decides on that platform's image of a multi-platform index.
const (
	LabPlatformOS   = "linux"
	LabPlatformArch = "amd64"
)

// labImage returns the digest whose scan counts for an artefact: the
// artefact itself, or, for a multi-platform index, its linux/amd64 image.
// Harbor makes an index's own report the worst of its children, and a scan
// of the whole index also covers attestation manifests its scanner does
// not support. An index without linux/amd64 is an error.
func (h HarborClient) labImage(ctx context.Context, repository, digest string) (string, error) {
	var art struct {
		References []struct {
			ChildDigest string `json:"child_digest"`
			Platform    struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
			} `json:"platform"`
		} `json:"references"`
	}
	if _, err := h.do(ctx, http.MethodGet, artifactPath(repository, digest), nil, &art); err != nil {
		return "", err
	}
	if len(art.References) == 0 {
		return digest, nil
	}
	for _, r := range art.References {
		if r.Platform.OS == LabPlatformOS && r.Platform.Architecture == LabPlatformArch && r.ChildDigest != "" && r.ChildDigest != digest {
			return r.ChildDigest, nil
		}
	}
	return "", fmt.Errorf("harbor: the index %s of %s has no %s/%s image", digest, repository, LabPlatformOS, LabPlatformArch)
}

// Scan implements Harbor: it scans the image whose scan counts (labImage).
// Harbor answers 409 Conflict while a scan of the image is running (the
// mirror project scans on push); that scan's report is the one the caller
// waits for.
func (h HarborClient) Scan(ctx context.Context, repository, digest string) error {
	image, err := h.labImage(ctx, repository, digest)
	if err != nil {
		return err
	}
	code, err := h.do(ctx, http.MethodPost, artifactPath(repository, image)+"/scan", map[string]any{}, nil)
	if code == http.StatusConflict {
		return nil
	}
	return err
}

// ScanReport implements Harbor: the status of the latest scan of the image
// whose scan counts (labImage) and, once it succeeded, its findings.
func (h HarborClient) ScanReport(ctx context.Context, repository, digest string) (ScanReport, error) {
	image, err := h.labImage(ctx, repository, digest)
	if err != nil {
		return ScanReport{}, err
	}
	digest = image
	var art struct {
		ScanOverview map[string]struct {
			ScanStatus string `json:"scan_status"`
		} `json:"scan_overview"`
	}
	if _, err := h.do(ctx, http.MethodGet, artifactPath(repository, digest)+"?with_scan_overview=true", nil, &art); err != nil {
		return ScanReport{}, err
	}
	var rep ScanReport
	for _, o := range art.ScanOverview {
		rep.Status = ScanStatus(o.ScanStatus)
	}
	if rep.Status != ScanSuccess {
		return rep, nil
	}
	var vulns map[string]struct {
		Vulnerabilities []struct {
			ID       string `json:"id"`
			Package  string `json:"package"`
			Severity string `json:"severity"`
		} `json:"vulnerabilities"`
	}
	if _, err := h.do(ctx, http.MethodGet, artifactPath(repository, digest)+"/additions/vulnerabilities", nil, &vulns); err != nil {
		return rep, err
	}
	for _, r := range vulns {
		for _, v := range r.Vulnerabilities {
			rep.Vulnerabilities = append(rep.Vulnerabilities, Vulnerability{ID: v.ID, Severity: v.Severity, Package: v.Package})
		}
	}
	return rep, nil
}

// EnsureProject creates a project or updates its settings.
func (h HarborClient) EnsureProject(ctx context.Context, p Project) error {
	meta := map[string]string{
		"public":    fmt.Sprint(p.Public),
		"auto_scan": fmt.Sprint(p.AutoScan),
	}
	if p.PreventSeverity != "" {
		meta["prevent_vul"], meta["severity"] = "true", p.PreventSeverity
	} else {
		meta["prevent_vul"] = "false"
	}
	status, err := h.do(ctx, http.MethodHead, "projects?project_name="+url.QueryEscape(p.Name), nil, nil)
	if err != nil && status != http.StatusNotFound {
		return err
	}
	if status == http.StatusNotFound {
		_, err = h.do(ctx, http.MethodPost, "projects", map[string]any{"project_name": p.Name, "metadata": meta}, nil)
		return err
	}
	_, err = h.do(ctx, http.MethodPut, "projects/"+url.PathEscape(p.Name), map[string]any{"metadata": meta}, nil)
	return err
}

// SetScanAllSchedule sets the schedule of the scan of every artefact.
func (h HarborClient) SetScanAllSchedule(ctx context.Context, cron string) error {
	var cur struct {
		Schedule *struct {
			Type string `json:"type"`
			Cron string `json:"cron"`
		} `json:"schedule"`
	}
	if _, err := h.do(ctx, http.MethodGet, "system/scanAll/schedule", nil, &cur); err != nil {
		return err
	}
	body := map[string]any{"schedule": map[string]string{"type": "Custom", "cron": cron}}
	if cur.Schedule == nil || cur.Schedule.Type == "" || cur.Schedule.Type == "None" {
		_, err := h.do(ctx, http.MethodPost, "system/scanAll/schedule", body, nil)
		return err
	}
	if cur.Schedule.Cron == cron {
		return nil
	}
	_, err := h.do(ctx, http.MethodPut, "system/scanAll/schedule", body, nil)
	return err
}

// SetCVEAllowlist replaces the system CVE allowlist.
func (h HarborClient) SetCVEAllowlist(ctx context.Context, ids []string) error {
	items := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		items = append(items, map[string]string{"cve_id": id})
	}
	_, err := h.do(ctx, http.MethodPut, "system/CVEAllowlist", map[string]any{"items": items}, nil)
	return err
}

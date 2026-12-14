// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
)

// A verified operator without officina-admin is refused before the run lock,
// before any SSH session and before any cluster write; the refusal is a
// denied audit event.
func TestRoleGateRefusesBeforeTheRunLock(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.signInRoles = []string{"officina-auditor"}
	r := e.run("apply")
	if r.code != exitNotAuthorised {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitNotAuthorised, r.stderr)
	}
	if !strings.Contains(r.stderr, "apply requires the platform role officina-admin; you have officina-auditor") {
		t.Errorf("stderr %q, want the role refusal", r.stderr)
	}
	if _, err := os.Stat(filepath.Join(e.state, "run.lock")); !os.IsNotExist(err) {
		t.Errorf("run lock touched before the role check: %v", err)
	}
	if w := e.kubeWrites(); len(w) != 0 {
		t.Errorf("cluster writes %v", w)
	}
	e.requireNoServerWrite()
	if !strings.Contains(spooledAudit(t, e), `"result":"denied"`) {
		t.Error("no denied audit event spooled")
	}
}

// plan is read-only but still an officina-admin command.
func TestRoleGateAppliesToPlan(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.signInRoles = nil
	r := e.run("plan")
	if r.code != exitNotAuthorised || !strings.Contains(r.stderr, "plan requires the platform role officina-admin; you have none") {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
}

func spooledAudit(t *testing.T, e *labEnv) string {
	t.Helper()
	var all strings.Builder
	_ = filepath.WalkDir(filepath.Join(e.state, "audit-spool"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p) //nolint:gosec // test state directory
			all.Write(b)
		}
		return nil
	})
	// Events reach the audit bucket when it answers, else the spool.
	for _, w := range e.store.Writes() {
		if w.Bucket == "officina-audit" {
			all.Write(w.Body)
		}
	}
	return strings.ReplaceAll(all.String(), " ", "")
}

// fakeDevice is the identity provider's device authorization and token
// endpoints for one user and its groups.
func fakeDevice(t *testing.T, user string, groups []string) (*httptest.Server, string) {
	t.Helper()
	claims, _ := json.Marshal(map[string]any{"preferred_username": user, "groups": groups})
	token := "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(claims) + ".c2ln"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/auth/device"):
			_ = json.NewEncoder(w).Encode(map[string]any{"device_code": "dc", "user_code": "ABCD-EFGH",
				"verification_uri": "https://keycloak.lab1.example.org/realms/officina/device", "interval": 1, "expires_in": 60})
		case strings.HasSuffix(r.URL.Path, "/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "expires_in": 300})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, token
}

func loginEnv(t *testing.T, groups []string) (*labEnv, string, string) {
	t.Helper()
	e := newLabEnv(t, "zero-change", false)
	srv, token := fakeDevice(t, "jdoe", groups)
	tokenDir := t.TempDir()
	e.deviceFlow = func(zone, runID string) *identity.DeviceFlow {
		if zone != "lab1.example.org" || runID == "" {
			t.Errorf("device flow for zone %q run %q", zone, runID)
		}
		return &identity.DeviceFlow{Issuer: srv.URL + "/realms/officina", ClientID: "officina-bootloader", HTTP: srv.Client(),
			TokenDir: tokenDir, PollInterval: time.Millisecond}
	}
	return e, token, tokenDir
}

func requireNoToken(t *testing.T, dir string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("token left in the run directory: %v", entries)
	}
}

func TestLoginPrintsTheVerifiedIdentityAndRoles(t *testing.T) {
	e, token, dir := loginEnv(t, []string{"/officina-auditor"})
	r := e.run("login")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "jdoe") || !strings.Contains(r.stdout, "officina-auditor") {
		t.Errorf("stdout %q, want the user name and roles", r.stdout)
	}
	if strings.Contains(r.stdout+r.stderr, token) {
		t.Error("the token was printed without --print-token")
	}
	if !strings.Contains(r.stderr, "ABCD-EFGH") {
		t.Errorf("the sign-in code is not on standard error: %q", r.stderr)
	}
	requireNoToken(t, dir)
	e.requireNoServerWrite()
	if w := e.kubeWrites(); len(w) != 0 {
		t.Errorf("login changed the cluster: %v", w)
	}
}

func TestLoginPrintToken(t *testing.T) {
	e, token, dir := loginEnv(t, []string{"/officina-admin"})
	r := e.run("login", "--print-token")
	if r.code != exitOK || strings.TrimSpace(r.stdout) != token {
		t.Fatalf("exit %d, stdout %q; want only the token", r.code, r.stdout)
	}
	if strings.Contains(r.stderr, token) {
		t.Error("the token is on standard error")
	}
	if strings.Contains(spooledAudit(t, e), token) {
		t.Error("the token is in the audit event")
	}
	requireNoToken(t, dir)
}

func TestLoginRefusedWithoutAdminOrAuditor(t *testing.T) {
	e, token, dir := loginEnv(t, []string{"/officina-developer"})
	r := e.run("login", "--print-token")
	if r.code != exitNotAuthorised {
		t.Fatalf("exit %d, want %d", r.code, exitNotAuthorised)
	}
	want := "login requires the platform role officina-admin or officina-auditor; you are jdoe with roles: officina-developer"
	if !strings.Contains(r.stderr, want) {
		t.Errorf("stderr %q, want %q", r.stderr, want)
	}
	if r.stdout != "" || strings.Contains(r.stderr, token) || strings.Contains(r.stderr, token[:20]) {
		t.Errorf("a refused login printed %q / %q", r.stdout, r.stderr)
	}
	requireNoToken(t, dir)
	if !strings.Contains(spooledAudit(t, e), `"result":"denied"`) {
		t.Error("no denied audit event")
	}

	e2, _, _ := loginEnv(t, nil)
	r = e2.run("login", "--output", "json")
	var doc map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil || r.code != exitNotAuthorised || doc["error"] != "role-not-sufficient" {
		t.Errorf("JSON refusal: exit %d, %q", r.code, r.stdout)
	}
}

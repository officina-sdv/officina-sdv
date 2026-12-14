// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const adminEntry = "officina/harbor/admin"

// registryLab answers what the break-glass reconciliation needs: the
// registry's admin login, its audit log and the password change, and the
// Kubernetes API's alert ConfigMap and Events. The identity provider is not
// served.
type registryLab struct {
	mu       sync.Mutex
	password string
	logins   []time.Time
	alerts   []string
	calls    []string
	// noAuditLog makes the registry answer 404 for its audit log.
	noAuditLog bool
}

func (r *registryLab) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, req.Method+" "+req.URL.Path)
	body, _ := io.ReadAll(req.Body)
	if p, ok := strings.CutPrefix(req.URL.Path, "/api/v2.0"); ok {
		if _, pw, _ := req.BasicAuth(); pw != r.password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case p == "/users/current":
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": 1})
		case p == "/users/1/password" && req.Method == http.MethodPut:
			var in map[string]string
			_ = json.Unmarshal(body, &in)
			r.password = in["new_password"]
		case p == "/robots":
			_, _ = w.Write([]byte("[]"))
		case p == "/auditlog-exts" && !r.noAuditLog:
			out := []map[string]string{}
			for _, t := range r.logins {
				out = append(out, map[string]string{"op_time": t.UTC().Format(time.RFC3339)})
			}
			_ = json.NewEncoder(w).Encode(out)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	switch {
	case strings.HasSuffix(req.URL.Path, "/configmaps/break-glass-alerts"):
		w.WriteHeader(http.StatusNotFound)
	case strings.HasSuffix(req.URL.Path, "/configmaps") && req.Method == http.MethodPost:
		r.alerts = append(r.alerts, string(body))
		w.WriteHeader(http.StatusCreated)
	case strings.HasSuffix(req.URL.Path, "/events") && req.Method == http.MethodPost:
		w.WriteHeader(http.StatusCreated)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

// labWithRegistry is a job lab whose registry and Kubernetes API answer;
// the admin password's entry holds sessions (comma-separated) as its
// recorded sessions.
func labWithRegistry(t *testing.T, sessions string) (*jobLab, *registryLab, []string) {
	t.Helper()
	l := newJobLab(t)
	reg := &registryLab{password: "registry-admin-canary"}
	srv := httptest.NewServer(reg)
	t.Cleanup(srv.Close)
	l.bao.Data[adminEntry] = map[string]string{"password": reg.password}
	l.bao.Custom[adminEntry] = map[string]string{"rotatedAt": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}
	if sessions != "" {
		l.bao.Custom[adminEntry]["handshakeSessions"] = sessions
	}
	return l, reg, []string{"--harbor-url=" + srv.URL, "--api-server=" + srv.URL}
}

// recentSessions is n session starts, ten minutes apart, the last one ten
// minutes ago.
func recentSessions(n int) (string, []time.Time) {
	list, times := make([]string, n), make([]time.Time, n)
	for i := range list {
		times[i] = time.Now().Add(-time.Duration(n-i) * 10 * time.Minute).UTC().Truncate(time.Second)
		list[i] = times[i].Format(time.RFC3339)
	}
	return strings.Join(list, ","), times
}

// A lab whose list of admin sessions is as long as the secret store accepts
// (24 sessions, 503 bytes) still gets its registry admin password issued
// rotated and its robots renewed: no write of the entry is refused.
func TestAdminSessionsOnALabWithAFullSessionList(t *testing.T) {
	for _, name := range []string{"rotate-harbor-admin", "rotate-robots"} {
		t.Run(name, func(t *testing.T) {
			full, sessions := recentSessions(24)
			if len(full) != 503 {
				t.Fatalf("the list has %d bytes, want 503", len(full))
			}
			l, reg, flags := labWithRegistry(t, full)
			code, out, errOut := l.run(name, flags...)
			if len(l.bao.Refused) != 0 || strings.Contains(errOut, "400 Bad Request") {
				t.Fatalf("the secret store refused a write of %v: exit %d stderr %q", l.bao.Refused, code, errOut)
			}
			if code != 0 {
				t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
			}
			if reg.password == "registry-admin-canary" || reg.password != l.bao.Data[adminEntry]["password"] {
				t.Error("the registry's admin password was not rotated, or the secret store holds another one")
			}
			got := l.bao.Custom[adminEntry]["handshakeSessions"]
			if n := strings.Count(got, ",") + 1; n != 25 || len(got) > 512 || !strings.HasPrefix(got, strconv.FormatInt(sessions[0].Unix(), 10)+",") {
				t.Errorf("%d sessions in %d bytes, want the 24 earlier ones and this one: %q", n, len(got), got)
			}
			requireNoSecret(t, "stderr", errOut)
		})
	}
}

// Both parts of the reconciliation are attempted whatever the other one
// does: when the registry cannot list its log and the identity provider
// cannot be reached either, the run names both failures, moves no marker
// and ends with exit 1.
func TestReconcileAttemptsBothPartsWhenBothFail(t *testing.T) {
	l, reg, flags := labWithRegistry(t, "")
	reg.noAuditLog = true
	code, out, errOut := l.run("reconcile-break-glass", flags...)
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	for _, part := range []string{"registry logins: ", "identity provider logins: "} {
		if !strings.Contains(errOut, part) {
			t.Errorf("stderr %q does not report %q", errOut, part)
		}
	}
	if !strings.Contains(out, "changes: 0") || len(reg.alerts) != 0 {
		t.Errorf("stdout %q, alerts %v", out, reg.alerts)
	}
	if at := l.bao.Custom[adminEntry]["reconciledAt"]; at != "" {
		t.Errorf("the registry part's marker moved to %q although its part failed", at)
	}
	requireNoSecret(t, "stderr", errOut)
}

// The reconciliation's registry part does not depend on the identity
// provider: while the handshake's client secret is missing, the registry's
// logins are still reconciled (a break-glass login gets its alert, the
// handshake's own sessions get none), the registry part's marker moves, and
// the run fails naming only the identity provider.
func TestReconcileRegistryLoginsWithoutTheIdentityProvider(t *testing.T) {
	full, sessions := recentSessions(24)
	l, reg, flags := labWithRegistry(t, full)
	breakGlass := time.Now().Add(-25 * time.Minute).UTC().Truncate(time.Second)
	// The registry's log, newest first: this run's own session, the
	// break-glass login, the handshake's recorded sessions.
	reg.logins = []time.Time{time.Now().UTC(), breakGlass}
	for i := len(sessions) - 1; i >= 0; i-- {
		reg.logins = append(reg.logins, sessions[i].Add(time.Second))
	}
	started := time.Now().UTC().Truncate(time.Second)
	code, out, errOut := l.run("reconcile-break-glass", flags...)
	if code != 1 || !strings.Contains(errOut, "identity provider logins: no client secret at kv/officina/keycloak/handshake-client") {
		t.Errorf("exit %d stderr %q, want the identity provider's failure", code, errOut)
	}
	if strings.Contains(errOut, "registry logins") || len(l.bao.Refused) != 0 {
		t.Errorf("the registry part failed: stderr %q, refused writes %v", errOut, l.bao.Refused)
	}
	if !strings.Contains(out, "changes: 1") || len(reg.alerts) != 1 || !strings.Contains(reg.alerts[0], breakGlass.Format(time.RFC3339)) {
		t.Errorf("stdout %q, alerts %v, want one alert for the login at %s", out, reg.alerts, breakGlass.Format(time.RFC3339))
	}
	md := l.bao.Custom[adminEntry]
	at, err := time.Parse(time.RFC3339, md["reconciledAt"])
	if err != nil || at.Before(started) || at.After(time.Now()) {
		t.Errorf("the registry part's marker is %q, want the start of this run", md["reconciledAt"])
	}
	if md["rotatedAt"] == "" || md["handshakeSessions"] == "" {
		t.Errorf("the marker replaced the entry's other metadata: %v", md)
	}
	if _, ok := l.bao.Custom["officina/keycloak/break-glass"]; ok {
		t.Error("the identity provider's marker was written although its part failed")
	}
	requireNoSecret(t, "stderr", errOut)

	// The next run reads only the logins since the marker: nothing new.
	reg.alerts = nil
	reg.logins = append([]time.Time{time.Now().UTC()}, reg.logins...)
	if _, out, _ := l.run("reconcile-break-glass", flags...); !strings.Contains(out, "changes: 0") || len(reg.alerts) != 0 {
		t.Errorf("second run: stdout %q, alerts %v", out, reg.alerts)
	}
}

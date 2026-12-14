// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harborapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/harborapi"
)

// The registry lists its audit log entries at /auditlog-exts and answers
// 404 on any other spelling. The admin logins are read there, filtered to
// the login operation of the user admin, newest first, with the times as
// the registry writes them (fractions of a second included).
func TestAdminLoginsReadTheRegistryAuditLog(t *testing.T) {
	var query map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2.0/users/current":
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": 1, "username": "admin"})
		case "/api/v2.0/auditlog-exts":
			query = r.URL.Query()
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 2, "username": "admin", "operation": "login", "op_time": "2026-11-24T10:15:30.123Z"},
				{"id": 1, "username": "admin", "operation": "login", "op_time": "2026-11-23T08:00:00Z"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	api, err := harborapi.Connector{BaseURL: srv.URL, HTTP: srv.Client()}.Login(context.Background(), "admin", "pw")
	if err != nil {
		t.Fatal(err)
	}
	got, err := api.AdminLogins(context.Background())
	if err != nil {
		t.Fatalf("admin logins: %v", err)
	}
	want := []time.Time{time.Date(2026, 11, 24, 10, 15, 30, 123000000, time.UTC), time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)}
	if len(got) != len(want) || !got[0].Equal(want[0]) || !got[1].Equal(want[1]) {
		t.Errorf("logins %v, want %v", got, want)
	}
	if q := query["q"]; len(q) != 1 || q[0] != "operation=login,username=admin" {
		t.Errorf("filter %v, want the login operation of the user admin", query["q"])
	}
	if s := query["sort"]; len(s) != 1 || s[0] != "-op_time" {
		t.Errorf("sort %v, want newest first", query["sort"])
	}
}

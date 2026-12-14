// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harborapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/harborapi"
)

type fakeRegistry struct {
	mu       sync.Mutex
	password string
	config   map[string]any
	members  map[int]map[string]any
	robots   map[int]map[string]any
	seq      int
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != f.password {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/api/v2.0")
	parts := strings.Split(strings.Trim(p, "/"), "/")
	switch {
	case p == "/users/current":
		writeJSON(w, map[string]any{"user_id": 1, "username": "admin"})
	case p == "/users/1/password" && r.Method == http.MethodPut:
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["old_password"] != f.password {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.password = in["new_password"]
	case p == "/users":
		writeJSON(w, []map[string]any{{"username": "admin"}, {"username": "dev1", "oidc_user_meta": map[string]any{"subiss": "x"}}})
	case p == "/configurations" && r.Method == http.MethodGet:
		out := map[string]any{}
		for k, v := range f.config {
			if k != "oidc_client_secret" {
				out[k] = map[string]any{"value": v, "editable": true}
			}
		}
		writeJSON(w, out)
	case p == "/configurations" && r.Method == http.MethodPut:
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		for k, v := range in {
			f.config[k] = v
		}
	case p == "/projects":
		writeJSON(w, []map[string]any{{"name": "officina-mirror"}, {"name": "officina-integration"}})
	case len(parts) == 3 && parts[2] == "members" && r.Method == http.MethodGet:
		out := []map[string]any{{"id": 99, "entity_name": "admin", "entity_type": "u", "role_name": "projectAdmin"}}
		for id, m := range f.members {
			if m["project"] == parts[1] {
				out = append(out, map[string]any{"id": id, "entity_name": m["group"], "entity_type": "g", "role_id": m["role_id"]})
			}
		}
		writeJSON(w, out)
	case len(parts) == 3 && parts[2] == "members" && r.Method == http.MethodPost:
		var in struct {
			RoleID int `json:"role_id"`
			Group  struct {
				Name string `json:"group_name"`
				Type int    `json:"group_type"`
			} `json:"member_group"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Group.Type != 3 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.seq++
		f.members[f.seq] = map[string]any{"project": parts[1], "group": in.Group.Name, "role_id": in.RoleID}
		w.WriteHeader(http.StatusCreated)
	case len(parts) == 4 && parts[2] == "members":
		id, _ := strconv.Atoi(parts[3])
		if r.Method == http.MethodDelete {
			delete(f.members, id)
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.members[id]["role_id"] = int(in["role_id"].(float64))
	case p == "/robots" && r.Method == http.MethodGet:
		out := []map[string]any{}
		for _, rb := range f.robots {
			out = append(out, rb)
		}
		writeJSON(w, out)
	case p == "/robots" && r.Method == http.MethodPost:
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.seq++
		days := int64(in["duration"].(float64))
		rb := map[string]any{"id": f.seq, "name": "robot$" + in["name"].(string), "level": in["level"],
			"expires_at": time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Unix() + days*86400, "permissions": in["permissions"]}
		f.robots[f.seq] = rb
		writeJSON(w, map[string]any{"id": f.seq, "name": rb["name"], "secret": "s-" + strconv.Itoa(f.seq), "expires_at": rb["expires_at"]})
	case len(parts) == 2 && parts[0] == "robots":
		id, _ := strconv.Atoi(parts[1])
		rb, ok := f.robots[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, rb)
		case http.MethodDelete:
			delete(f.robots, id)
		case http.MethodPut:
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			rb["expires_at"] = time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC).Unix() + int64(in["duration"].(float64))*86400
		case http.MethodPatch:
			writeJSON(w, map[string]any{"secret": "refreshed"})
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func login(t *testing.T) (*fakeRegistry, harbor.API) {
	t.Helper()
	f := &fakeRegistry{password: "pw", config: map[string]any{}, members: map[int]map[string]any{}, robots: map[int]map[string]any{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	conn := harborapi.Connector{BaseURL: srv.URL, HTTP: srv.Client()}
	if _, err := conn.Login(context.Background(), "admin", "wrong"); err == nil {
		t.Error("a wrong password logged in")
	}
	api, err := conn.Login(context.Background(), "admin", "pw")
	if err != nil {
		t.Fatal(err)
	}
	return f, api
}

func TestOIDCSettingsWithoutTheSecretInTheRead(t *testing.T) {
	f, api := login(t)
	ctx := context.Background()
	want := harbor.OIDCConfig{Endpoint: "https://keycloak.lab/realms/officina", ClientID: "harbor", ClientSecret: "s3",
		Scope: "openid,profile,email,groups", GroupsClaim: "groups", AdminGroup: "officina-admin", GroupFilter: "^officina-", VerifyCert: true}
	if err := api.SetOIDCConfig(ctx, want); err != nil {
		t.Fatal(err)
	}
	if f.config["auth_mode"] != "oidc_auth" || f.config["oidc_client_secret"] != "s3" || f.config["oidc_auto_onboard"] != true {
		t.Errorf("configuration %v", f.config)
	}
	got, err := api.OIDCConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want.ClientSecret = ""
	if got == nil || *got != want {
		t.Errorf("read %+v, want %+v", got, want)
	}
}

func TestMembersByRole(t *testing.T) {
	_, api := login(t)
	ctx := context.Background()
	if err := api.SetMember(ctx, "officina-mirror", harbor.Member{Group: "officina-viewer", Role: "limitedGuest"}); err != nil {
		t.Fatal(err)
	}
	if err := api.SetMember(ctx, "officina-mirror", harbor.Member{Group: "officina-developer", Role: "guest"}); err != nil {
		t.Fatal(err)
	}
	if err := api.SetMember(ctx, "officina-mirror", harbor.Member{Group: "officina-developer", Role: "developer"}); err != nil {
		t.Fatal(err)
	}
	got, err := api.Members(ctx, "officina-mirror")
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b harbor.Member) int { return strings.Compare(a.Group, b.Group) })
	want := []harbor.Member{{Group: "officina-developer", Role: "developer"}, {Group: "officina-viewer", Role: "limitedGuest"}}
	if !slices.Equal(got, want) {
		t.Errorf("members %v, want %v (users left out)", got, want)
	}
	if err := api.RemoveMember(ctx, "officina-mirror", "officina-viewer"); err != nil {
		t.Fatal(err)
	}
	if got, _ := api.Members(ctx, "officina-mirror"); len(got) != 1 {
		t.Errorf("after removal %v", got)
	}
	if p, err := api.Projects(ctx); err != nil || len(p) != 2 {
		t.Errorf("projects %v %v", p, err)
	}
}

func TestRobotsAndAdminPassword(t *testing.T) {
	f, api := login(t)
	ctx := context.Background()
	perms := []harbor.Permission{{Project: "officina-mirror", Access: []string{"pull", "push"}}}
	r, secret, err := api.CreateRobot(ctx, harbor.Robot{Name: "robot$officina-ci-a", Level: "system", Permissions: perms}, 7)
	if err != nil || secret == "" || r.ID == 0 || r.Name != "robot$officina-ci-a" {
		t.Fatalf("create %+v %q %v", r, secret, err)
	}
	robots, err := api.Robots(ctx)
	if err != nil || len(robots) != 1 || !slices.EqualFunc(robots[0].Permissions, perms, func(a, b harbor.Permission) bool {
		return a.Project == b.Project && slices.Equal(a.Access, b.Access)
	}) {
		t.Fatalf("robots %+v %v", robots, err)
	}
	if !robots[0].ExpiresAt.Equal(time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("expires %v", robots[0].ExpiresAt)
	}
	r2, s2, err := api.RefreshRobot(ctx, r.ID, 7)
	if err != nil || s2 != "refreshed" || !r2.ExpiresAt.Equal(time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("refresh %+v %q %v", r2, s2, err)
	}
	if err := api.DeleteRobot(ctx, r.ID); err != nil || len(f.robots) != 0 {
		t.Errorf("delete %v", err)
	}
	users, err := api.OIDCUsers(ctx)
	if err != nil || !slices.Equal(users, []string{"dev1"}) {
		t.Errorf("OIDC users %v %v", users, err)
	}
	if err := api.SetAdminPassword(ctx, "next"); err != nil || f.password != "next" {
		t.Fatalf("admin password %v", err)
	}
	if err := api.SetAdminPassword(ctx, "third"); err != nil || f.password != "third" {
		t.Errorf("second change with the new password: %v", err)
	}
}

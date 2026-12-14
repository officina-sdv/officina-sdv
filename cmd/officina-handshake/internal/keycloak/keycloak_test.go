// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package keycloak_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/keycloak"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
)

// fakeKC is the part of the identity provider's token endpoint and admin API
// the tests reach, for realm officina and master.
type fakeKC struct {
	mu       sync.Mutex
	clients  map[string]map[string]any // uuid -> representation
	secrets  map[string]string         // uuid -> secret
	rotated  map[string]string         // uuid -> previous secret
	defaults map[string][]string       // uuid -> default client scope names
	users    map[string]map[string]any // id -> representation
	pass     map[string]string         // id -> password
	seq      int
	logins   []string
}

func newFake() *fakeKC {
	return &fakeKC{clients: map[string]map[string]any{}, secrets: map[string]string{}, rotated: map[string]string{},
		defaults: map[string][]string{}, users: map[string]map[string]any{}, pass: map[string]string{}}
}

func (f *fakeKC) id() string { f.seq++; return fmt.Sprintf("id-%d", f.seq) }

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeKC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	if p == "/realms/master/protocol/openid-connect/token" {
		_ = r.ParseForm()
		ok := (r.Form.Get("grant_type") == "password" && r.Form.Get("username") == "temp-admin" && r.Form.Get("password") == "pw" && r.Form.Get("client_id") == "admin-cli") ||
			(r.Form.Get("grant_type") == "client_credentials" && r.Form.Get("client_id") == "officina-handshake" && r.Form.Get("client_secret") == "hs-secret")
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			writeJSON(w, map[string]string{"error": "invalid_grant"})
			return
		}
		f.logins = append(f.logins, r.Form.Get("grant_type"))
		writeJSON(w, map[string]any{"access_token": "tok", "expires_in": 60})
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	rest, ok := strings.CutPrefix(p, "/admin/realms/officina")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	switch {
	case rest == "" && r.Method == http.MethodGet:
		writeJSON(w, map[string]any{"realm": "officina", "enabled": true, "eventsEnabled": true, "adminEventsEnabled": true})
	case rest == "/client-policies/policies":
		writeJSON(w, map[string]any{"policies": []any{}})
	case rest == "/client-policies/profiles":
		writeJSON(w, map[string]any{"profiles": []any{}})
	case rest == "/roles":
		writeJSON(w, []map[string]any{{"name": "offline_access"}, {"name": "uma_authorization"}, {"name": "default-roles-officina"}, {"name": "officina-viewer"}})
	case rest == "/clients" && r.Method == http.MethodGet:
		out := []map[string]any{}
		for _, c := range f.clients {
			if c["clientId"] == r.URL.Query().Get("clientId") {
				c["defaultClientScopes"] = f.defaults[c["id"].(string)]
				out = append(out, c)
			}
		}
		writeJSON(w, out)
	case rest == "/clients" && r.Method == http.MethodPost:
		var c map[string]any
		_ = json.NewDecoder(r.Body).Decode(&c)
		id := f.id()
		c["id"] = id
		f.clients[id] = c
		f.defaults[id] = []string{"web-origins", "acr", "profile", "roles", "basic", "email"}
		w.Header().Set("Location", "http://x/admin/realms/officina/clients/"+id)
		w.WriteHeader(http.StatusCreated)
	case len(parts) == 2 && parts[0] == "clients" && r.Method == http.MethodPut:
		var c map[string]any
		_ = json.NewDecoder(r.Body).Decode(&c)
		c["id"] = parts[1]
		f.clients[parts[1]] = c
		w.WriteHeader(http.StatusNoContent)
	case len(parts) == 2 && parts[0] == "clients" && r.Method == http.MethodDelete:
		delete(f.clients, parts[1])
		w.WriteHeader(http.StatusNoContent)
	case len(parts) == 3 && parts[2] == "client-secret" && r.Method == http.MethodGet:
		writeJSON(w, map[string]string{"type": "secret", "value": f.secrets[parts[1]]})
	case len(parts) == 3 && parts[2] == "client-secret" && r.Method == http.MethodPost:
		if old := f.secrets[parts[1]]; old != "" {
			f.rotated[parts[1]] = old
			attrs, _ := f.clients[parts[1]]["attributes"].(map[string]any)
			if attrs == nil {
				attrs = map[string]any{}
			}
			attrs["client.secret.rotated.expiration.time"] = "1798761600"
			f.clients[parts[1]]["attributes"] = attrs
		}
		f.secrets[parts[1]] = "secret-" + f.id()
		writeJSON(w, map[string]string{"type": "secret", "value": f.secrets[parts[1]]})
	case rest == "/client-scopes":
		writeJSON(w, []map[string]any{{"id": "s-groups", "name": "groups"}, {"id": "s-kube", "name": "kubernetes"}, {"id": "s-profile", "name": "profile"}})
	case len(parts) == 4 && parts[2] == "default-client-scopes":
		name := map[string]string{"s-groups": "groups", "s-kube": "kubernetes", "s-profile": "profile"}[parts[3]]
		d := f.defaults[parts[1]]
		if r.Method == http.MethodPut && !slices.Contains(d, name) {
			f.defaults[parts[1]] = append(d, name)
		}
		if r.Method == http.MethodDelete {
			f.defaults[parts[1]] = slices.DeleteFunc(d, func(s string) bool { return s == name })
		}
		w.WriteHeader(http.StatusNoContent)
	case rest == "/users" && r.Method == http.MethodGet:
		out := []map[string]any{}
		q := r.URL.Query()
		for _, u := range f.users {
			if q.Get("username") != "" && u["username"] == q.Get("username") {
				out = append(out, u)
			}
			if k, v, ok := strings.Cut(q.Get("q"), ":"); ok {
				if attrs, _ := u["attributes"].(map[string]any); attrs != nil {
					if vs, _ := attrs[k].([]any); len(vs) == 1 && vs[0] == v {
						out = append(out, u)
					}
				}
			}
		}
		writeJSON(w, out)
	case rest == "/users" && r.Method == http.MethodPost:
		var u map[string]any
		_ = json.NewDecoder(r.Body).Decode(&u)
		id := f.id()
		u["id"] = id
		f.users[id] = u
		w.Header().Set("Location", "http://x/admin/realms/officina/users/"+id)
		w.WriteHeader(http.StatusCreated)
	case rest == "/users/profile" && r.Method == http.MethodGet:
		writeJSON(w, map[string]any{"attributes": []any{map[string]any{"name": "username"}}})
	case rest == "/users/profile" && r.Method == http.MethodPut:
		var prof map[string]any
		_ = json.NewDecoder(r.Body).Decode(&prof)
		if prof["unmanagedAttributePolicy"] != "ADMIN_EDIT" || prof["attributes"] == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeJSON(w, prof)
	case len(parts) == 3 && parts[0] == "users" && parts[2] == "reset-password":
		var c map[string]any
		_ = json.NewDecoder(r.Body).Decode(&c)
		f.pass[parts[1]] = fmt.Sprint(c["value"], "/", c["temporary"])
		w.WriteHeader(http.StatusNoContent)
	case rest == "/events" && r.URL.Query().Get("user") == "id-7":
		// 150 logins, one a minute, newest first, served in pages.
		q := r.URL.Query()
		first, _ := strconv.Atoi(q.Get("first"))
		size, _ := strconv.Atoi(q.Get("max"))
		var page []map[string]any
		for i := first; i < 150 && i < first+size; i++ {
			page = append(page, map[string]any{"time": manyLoginsBase.Add(time.Duration(149-i) * time.Minute).UnixMilli(), "type": "LOGIN"})
		}
		writeJSON(w, page)
	case rest == "/events":
		if r.URL.Query().Get("type") != "LOGIN" || r.URL.Query().Get("user") != "id-9" {
			writeJSON(w, []any{})
			return
		}
		writeJSON(w, []map[string]any{{"time": int64(1793534400000), "type": "LOGIN"}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func connect(t *testing.T) (*fakeKC, sso.Admin, keycloak.Connector) {
	t.Helper()
	f := newFake()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	conn := keycloak.Connector{BaseURL: srv.URL, HTTP: srv.Client()}
	if _, err := conn.AsUser(context.Background(), "temp-admin", "wrong"); err == nil {
		t.Error("a wrong password logged in")
	}
	a, err := conn.AsClient(context.Background(), "officina-handshake", "hs-secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.AsUser(context.Background(), "temp-admin", "pw"); err != nil {
		t.Errorf("temporary administrator login: %v", err)
	}
	return f, a, conn
}

func TestClientRoundTrip(t *testing.T) {
	_, a, _ := connect(t)
	ctx := context.Background()
	if c, err := a.Client(ctx, "officina", "officina-bootloader"); c != nil || err != nil {
		t.Fatalf("missing client: %v %v", c, err)
	}
	want := sso.Client{ClientID: "officina-bootloader", Public: true, DeviceGrant: true, AccessTokenLifespan: 300,
		DefaultScopes: []string{"groups", "kubernetes"}}
	if err := a.PutClient(ctx, "officina", want); err != nil {
		t.Fatal(err)
	}
	got, err := a.Client(ctx, "officina", "officina-bootloader")
	if err != nil || got == nil {
		t.Fatalf("read back: %v %v", got, err)
	}
	slices.Sort(got.DefaultScopes)
	if got.ClientID != want.ClientID || !got.Public || !got.DeviceGrant || got.StandardFlow || got.DirectAccessGrants ||
		got.AccessTokenLifespan != 300 || !slices.Equal(got.DefaultScopes, want.DefaultScopes) {
		t.Errorf("read back %+v, want %+v (built-in default scopes left out)", *got, want)
	}
	// Narrowing the managed scopes removes the dropped one only.
	want.DefaultScopes = []string{"groups"}
	want.PKCE, want.StandardFlow, want.RedirectURIs = true, true, []string{"https://argocd.example/auth/callback"}
	if err := a.PutClient(ctx, "officina", want); err != nil {
		t.Fatal(err)
	}
	got, _ = a.Client(ctx, "officina", "officina-bootloader")
	if !slices.Equal(got.DefaultScopes, []string{"groups"}) || !got.PKCE || !got.StandardFlow || !slices.Equal(got.RedirectURIs, want.RedirectURIs) {
		t.Errorf("updated client %+v", *got)
	}
	if err := a.DeleteClient(ctx, "officina", "officina-bootloader"); err != nil {
		t.Fatal(err)
	}
	if c, _ := a.Client(ctx, "officina", "officina-bootloader"); c != nil {
		t.Error("client not deleted")
	}
}

func TestClientSecretsAndRotation(t *testing.T) {
	_, a, conn := connect(t)
	ctx := context.Background()
	if err := a.PutClient(ctx, "officina", sso.Client{ClientID: "harbor", StandardFlow: true}); err != nil {
		t.Fatal(err)
	}
	if s, err := a.ClientSecret(ctx, "officina", "missing"); s != "" || err != nil {
		t.Errorf("secret of a missing client: %q %v", s, err)
	}
	first, err := a.RegenerateClientSecret(ctx, "officina", "harbor")
	if err != nil || first == "" {
		t.Fatalf("regenerate: %q %v", first, err)
	}
	if s, _ := a.ClientSecret(ctx, "officina", "harbor"); s != first {
		t.Errorf("current secret %q, want the regenerated one", s)
	}
	rot, err := conn.Rotator(ctx, "officina-handshake", "hs-secret")
	if err != nil {
		t.Fatal(err)
	}
	next, until, err := rot.RotateClientSecret(ctx, "officina", "harbor")
	if err != nil || next == "" || next == first {
		t.Fatalf("rotate: %q %v", next, err)
	}
	if !until.Equal(time.Unix(1798761600, 0)) {
		t.Errorf("previous secret valid until %v", until)
	}
}

func TestUsersPasswordsAndLastLogin(t *testing.T) {
	f, a, _ := connect(t)
	ctx := context.Background()
	u, err := a.PutUser(ctx, "officina", sso.User{Username: "admin@example.org", Email: "admin@example.org", DisplayName: "Lab Administrator",
		Enabled: true, Attributes: map[string]string{"officina-first-admin": "true"}, RequiredActions: []string{"UPDATE_PASSWORD"}, Groups: []string{"officina-admin"}})
	if err != nil || u.ID == "" {
		t.Fatalf("create user: %+v %v", u, err)
	}
	rep := f.users[u.ID]
	if g, _ := rep["groups"].([]any); len(g) != 1 || g[0] != "/officina-admin" {
		t.Errorf("groups on create %v", rep["groups"])
	}
	byAttr, err := a.UsersByAttribute(ctx, "officina", "officina-first-admin", "true")
	if err != nil || len(byAttr) != 1 || byAttr[0].DisplayName != "Lab Administrator" || byAttr[0].Attributes["officina-first-admin"] != "true" {
		t.Errorf("by attribute %+v %v", byAttr, err)
	}
	got, err := a.UserByUsername(ctx, "officina", "admin@example.org")
	if err != nil || got == nil || got.ID != u.ID || got.Email != "admin@example.org" {
		t.Errorf("by user name %+v %v", got, err)
	}
	if m, _ := a.UserByUsername(ctx, "officina", "nobody"); m != nil {
		t.Errorf("missing user %+v", m)
	}
	if err := a.SetPassword(ctx, "officina", u.ID, "one-time", true); err != nil || f.pass[u.ID] != "one-time/true" {
		t.Errorf("password %q %v", f.pass[u.ID], err)
	}
	if at, err := a.LastLogin(ctx, "officina", "id-9"); err != nil || !at.Equal(time.UnixMilli(1793534400000)) {
		t.Errorf("last login %v %v", at, err)
	}
	if at, err := a.LastLogin(ctx, "officina", u.ID); err != nil || !at.IsZero() {
		t.Errorf("never logged in: %v %v", at, err)
	}
}

func TestRealmRolesLeaveTheBuiltInsOut(t *testing.T) {
	_, a, _ := connect(t)
	r, err := a.Realm(context.Background(), "officina")
	if err != nil || r == nil {
		t.Fatalf("realm %v %v", r, err)
	}
	if !slices.Equal(r.Roles, []string{"officina-viewer"}) || !r.LoginEvents || !r.AdminEvents || r.AdminEventDetails {
		t.Errorf("realm %+v, want only the platform role and the events as set", *r)
	}
	if m, err := a.Realm(context.Background(), "missing"); m != nil || err != nil {
		t.Errorf("missing realm %v %v", m, err)
	}
}

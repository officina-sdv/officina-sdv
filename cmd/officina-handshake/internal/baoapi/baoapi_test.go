// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package baoapi_test

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/baoapi"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/kv"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/openbao"
)

// fakeSys keeps the system and auth API's objects as the JSON they were
// written with; reads leave secrets out, as the secret store does.
type fakeSys struct {
	mu      sync.Mutex
	auths   map[string]string
	objects map[string]map[string]any
	audits  map[string]map[string]any
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeSys) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	if p == "auth/kubernetes/login" {
		writeJSON(w, map[string]any{"auth": map[string]any{"client_token": "t"}})
		return
	}
	if r.Header.Get("X-Vault-Token") != "t" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var in map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	switch {
	case p == "sys/auth":
		data := map[string]any{}
		for k, v := range f.auths {
			data[k] = map[string]any{"type": v}
		}
		writeJSON(w, map[string]any{"data": data})
	case strings.HasPrefix(p, "sys/auth/"):
		f.auths[strings.TrimPrefix(p, "sys/auth/")+"/"] = in["type"].(string)
		w.WriteHeader(http.StatusNoContent)
	case p == "sys/audit":
		data := map[string]any{}
		for k, v := range f.audits {
			data[k] = v
		}
		writeJSON(w, map[string]any{"data": data})
	case strings.HasPrefix(p, "sys/audit/"):
		// The secret store refuses audit devices created through its API.
		w.WriteHeader(http.StatusBadRequest)
	case p == "auth/oidc/role" && r.URL.Query().Get("list") == "true":
		var keys []string
		for k := range f.objects {
			if n, ok := strings.CutPrefix(k, "auth/oidc/role/"); ok {
				keys = append(keys, n)
			}
		}
		if len(keys) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, map[string]any{"data": map[string]any{"keys": keys}})
	default:
		switch r.Method {
		case http.MethodGet:
			o, ok := f.objects[p]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			out := maps.Clone(o)
			delete(out, "oidc_client_secret")
			writeJSON(w, map[string]any{"data": out})
		case http.MethodDelete:
			delete(f.objects, p)
			w.WriteHeader(http.StatusNoContent)
		default:
			f.objects[p] = in
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func client(t *testing.T) (*fakeSys, *baoapi.Client) {
	t.Helper()
	f := &fakeSys{auths: map[string]string{"token/": "token"}, objects: map[string]map[string]any{},
		audits: map[string]map[string]any{
			"file/": {"type": "file", "options": map[string]any{"file_path": "/openbao/audit/audit.log", "mode": "0600"}},
			"http/": {"type": "http", "options": map[string]any{"uri": "https://collector/a", "skip_test": "true"}},
		}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	k := &kv.Client{Addr: srv.URL, HTTP: srv.Client()}
	if err := k.Login(context.Background(), "officina-handshake", "jwt"); err != nil {
		t.Fatal(err)
	}
	return f, &baoapi.Client{KV: k}
}

func TestAuthAndOIDCConfig(t *testing.T) {
	f, c := client(t)
	ctx := context.Background()
	if err := c.EnableAuth(ctx, "oidc/", "oidc"); err != nil {
		t.Fatal(err)
	}
	if a, err := c.AuthMethods(ctx); err != nil || a["oidc/"] != "oidc" || a["token/"] != "token" {
		t.Errorf("auth methods %v %v", a, err)
	}
	if got, err := c.OIDCConfig(ctx); got != nil || err != nil {
		t.Errorf("unset config %+v %v", got, err)
	}
	want := openbao.OIDCConfig{DiscoveryURL: "https://keycloak.lab/realms/officina", ClientID: "openbao", ClientSecret: "s", DefaultRole: "officina-user"}
	if err := c.SetOIDCConfig(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := c.OIDCConfig(ctx)
	want.ClientSecret = ""
	if err != nil || got == nil || *got != want {
		t.Errorf("config %+v %v", got, err)
	}
	if err := c.SetClientSecret(ctx, "renewed"); err != nil {
		t.Fatal(err)
	}
	o := f.objects["auth/oidc/config"]
	if o["oidc_client_secret"] != "renewed" || o["oidc_discovery_url"] != want.DiscoveryURL || o["default_role"] != want.DefaultRole {
		t.Errorf("after the secret change %v", o)
	}
}

func TestRolesPoliciesAndAudit(t *testing.T) {
	_, c := client(t)
	ctx := context.Background()
	if roles, err := c.OIDCRoles(ctx); err != nil || len(roles) != 0 {
		t.Errorf("no roles: %v %v", roles, err)
	}
	role := openbao.OIDCRole{Name: "officina-admin", BoundClaims: map[string][]string{"groups": {"officina-admin"}}, GroupsClaim: "groups",
		Policies: []string{"officina-admin"}, AllowedRedirectURIs: []string{"https://bao.lab/ui/vault/auth/oidc/oidc/callback"}}
	if err := c.SetOIDCRole(ctx, role); err != nil {
		t.Fatal(err)
	}
	roles, err := c.OIDCRoles(ctx)
	if err != nil || len(roles) != 1 || !reflect.DeepEqual(roles[0], role) {
		t.Errorf("roles %+v %v", roles, err)
	}
	if err := c.DeleteOIDCRole(ctx, "officina-admin"); err != nil {
		t.Fatal(err)
	}
	if p, err := c.Policy(ctx, "officina-admin"); p != "" || err != nil {
		t.Errorf("missing policy %q %v", p, err)
	}
	if err := c.SetPolicy(ctx, "officina-admin", "path \"x\" {}\n"); err != nil {
		t.Fatal(err)
	}
	if p, _ := c.Policy(ctx, "officina-admin"); p != "path \"x\" {}\n" {
		t.Errorf("policy %q", p)
	}
	// The declared devices are read with their options.
	devs, err := c.AuditDevices(ctx)
	if err != nil || devs["http/"].Type != "http" || devs["http/"].Options["uri"] != "https://collector/a" ||
		devs["http/"].Options["skip_test"] != "true" || devs["file/"].Type != "file" {
		t.Errorf("audit devices %+v %v", devs, err)
	}
	if !slices.Contains(slices.Collect(maps.Keys(devs)), "file/") {
		t.Error("file device gone")
	}
}

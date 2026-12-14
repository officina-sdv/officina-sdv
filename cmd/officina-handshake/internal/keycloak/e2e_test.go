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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/keycloak"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

type obj = map[string]any

// principal is a user or group with its direct role mappings.
type principal struct {
	rep         obj
	realmRoles  []string
	clientRoles map[string][]string // client UUID -> role names
}

type kcClient struct {
	rep      obj
	secret   string
	defaults []string // client scope IDs
	saUser   string
	roles    []string
}

type kcRealm struct {
	name     string
	rep      obj
	roles    []string
	scopes   []obj
	policies obj
	profiles obj
	events   obj
	profile  obj
	clients  map[string]*kcClient
	users    map[string]*principal
	groups   map[string]*principal
	perms    map[string]obj
	authzPol map[string]obj
}

// fullKC is a stateful fake of the identity provider's token endpoint and
// the admin API paths the client uses.
type fullKC struct {
	mu     sync.Mutex
	realms map[string]*kcRealm
	seq    int
	reqs   int
}

func (f *fullKC) id(prefix string) string { f.seq++; return fmt.Sprintf("%s-%d", prefix, f.seq) }

func (f *fullKC) newRealm(name string) *kcRealm {
	r := &kcRealm{name: name, rep: obj{"realm": name, "enabled": true}, roles: []string{"offline_access", "uma_authorization", "default-roles-" + name},
		policies: obj{"policies": []any{}}, profiles: obj{"profiles": []any{}}, events: obj{"enabledEventTypes": []any{"LOGIN_ERROR"}},
		profile: obj{"attributes": []any{obj{"name": "username"}}}, clients: map[string]*kcClient{}, users: map[string]*principal{},
		groups: map[string]*principal{}, perms: map[string]obj{}, authzPol: map[string]obj{}}
	r.scopes = []obj{{"id": f.id("scope"), "name": "profile", "protocol": "openid-connect"}}
	if name == sso.MasterRealm {
		r.roles = append(r.roles, "admin", "create-realm")
		f.addClient(r, obj{"clientId": "admin-cli", "publicClient": true})
	} else {
		mgmt := f.addClient(r, obj{"clientId": "realm-management", "bearerOnly": true})
		mgmt.roles = []string{"realm-admin", "manage-users"}
	}
	f.realms[name] = r
	return r
}

func (f *fullKC) addClient(r *kcRealm, rep obj) *kcClient {
	id := f.id("client")
	rep["id"] = id
	c := &kcClient{rep: rep}
	for _, s := range r.scopes {
		if s["name"] == "profile" {
			c.defaults = append(c.defaults, s["id"].(string))
		}
	}
	if rep["serviceAccountsEnabled"] == true {
		c.saUser = f.id("user")
		r.users[c.saUser] = &principal{rep: obj{"id": c.saUser, "username": "service-account-" + rep["clientId"].(string), "enabled": true},
			realmRoles: []string{"default-roles-" + r.name}, clientRoles: map[string][]string{}}
	}
	r.clients[id] = c
	return c
}

func (r *kcRealm) clientByID(clientID string) *kcClient {
	for _, c := range r.clients {
		if c.rep["clientId"] == clientID {
			return c
		}
	}
	return nil
}

func newFullKC() *fullKC {
	f := &fullKC{realms: map[string]*kcRealm{}}
	m := f.newRealm(sso.MasterRealm)
	m.users["temp"] = &principal{rep: obj{"id": "temp", "username": "temp-admin", "enabled": true}, realmRoles: []string{"admin"}, clientRoles: map[string][]string{}}
	return f
}

func decode(r *http.Request) obj {
	var o obj
	_ = json.NewDecoder(r.Body).Decode(&o)
	return o
}

func decodeList(r *http.Request) []obj {
	var o []obj
	_ = json.NewDecoder(r.Body).Decode(&o)
	return o
}

func (f *fullKC) mappings(r *kcRealm, p *principal) obj {
	realm := []obj{}
	for _, n := range p.realmRoles {
		realm = append(realm, obj{"id": "role-" + n, "name": n})
	}
	clients := obj{}
	for cid, names := range p.clientRoles {
		if len(names) == 0 {
			continue
		}
		var ms []obj
		for _, n := range names {
			ms = append(ms, obj{"id": "crole-" + n, "name": n})
		}
		clients[r.clients[cid].rep["clientId"].(string)] = obj{"mappings": ms}
	}
	return obj{"realmMappings": realm, "clientMappings": clients}
}

func names(list []obj) []string {
	var out []string
	for _, o := range list {
		out = append(out, o["name"].(string))
	}
	return out
}

func (f *fullKC) roleMappings(w http.ResponseWriter, r *http.Request, realm *kcRealm, p *principal, rest []string) {
	switch {
	case len(rest) == 0:
		writeJSON(w, f.mappings(realm, p))
	case rest[0] == "realm" && r.Method == http.MethodPost:
		p.realmRoles = append(p.realmRoles, names(decodeList(r))...)
	case rest[0] == "realm" && r.Method == http.MethodDelete:
		drop := names(decodeList(r))
		p.realmRoles = slices.DeleteFunc(p.realmRoles, func(s string) bool { return slices.Contains(drop, s) })
	case rest[0] == "clients" && r.Method == http.MethodPost:
		p.clientRoles[rest[1]] = append(p.clientRoles[rest[1]], names(decodeList(r))...)
	case rest[0] == "clients" && r.Method == http.MethodDelete:
		drop := names(decodeList(r))
		p.clientRoles[rest[1]] = slices.DeleteFunc(p.clientRoles[rest[1]], func(s string) bool { return slices.Contains(drop, s) })
	}
}

func (f *fullKC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs++
	if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
		_ = r.ParseForm()
		m := f.realms[sso.MasterRealm]
		ok := false
		switch r.Form.Get("grant_type") {
		case "password":
			for _, u := range m.users {
				ok = ok || (u.rep["username"] == r.Form.Get("username") && r.Form.Get("password") == "pw")
			}
		case "client_credentials":
			c := m.clientByID(r.Form.Get("client_id"))
			ok = c != nil && c.secret != "" && c.secret == r.Form.Get("client_secret")
		}
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, obj{"access_token": "tok"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/admin/realms")
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if p == "" && r.Method == http.MethodPost {
		rep := decode(r)
		f.newRealm(rep["realm"].(string)).rep["enabled"] = rep["enabled"]
		w.WriteHeader(http.StatusCreated)
		return
	}
	realm, ok := f.realms[parts[0]]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	rest := parts[1:]
	q := r.URL.Query()
	notFound := func() { w.WriteHeader(http.StatusNotFound) }
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		writeJSON(w, realm.rep)
	case len(rest) == 0 && r.Method == http.MethodPut:
		for k, v := range decode(r) {
			realm.rep[k] = v
		}
		if realm.rep["adminPermissionsEnabled"] == true && realm.clientByID("admin-permissions") == nil {
			f.addClient(realm, obj{"clientId": "admin-permissions"})
		}
	case rest[0] == "roles" && len(rest) == 1 && r.Method == http.MethodGet:
		var out []obj
		for _, n := range realm.roles {
			out = append(out, obj{"id": "role-" + n, "name": n})
		}
		writeJSON(w, out)
	case rest[0] == "roles" && len(rest) == 1:
		realm.roles = append(realm.roles, decode(r)["name"].(string))
		w.WriteHeader(http.StatusCreated)
	case rest[0] == "roles":
		if !slices.Contains(realm.roles, rest[1]) {
			notFound()
			return
		}
		writeJSON(w, obj{"id": "role-" + rest[1], "name": rest[1]})
	case rest[0] == "events" && len(rest) == 2 && r.Method == http.MethodGet:
		writeJSON(w, realm.events)
	case rest[0] == "events" && len(rest) == 2:
		realm.events = decode(r)
	case rest[0] == "events":
		writeJSON(w, []obj{})
	case rest[0] == "client-scopes" && len(rest) == 1 && r.Method == http.MethodGet:
		writeJSON(w, realm.scopes)
	case rest[0] == "client-scopes" && len(rest) == 1:
		s := decode(r)
		s["id"] = f.id("scope")
		for _, m := range s["protocolMappers"].([]any) {
			m.(obj)["id"] = f.id("mapper")
		}
		realm.scopes = append(realm.scopes, s)
		w.WriteHeader(http.StatusCreated)
	case rest[0] == "client-scopes":
		for _, s := range realm.scopes {
			if s["id"] != rest[1] {
				continue
			}
			ms, _ := s["protocolMappers"].([]any)
			if r.Method == http.MethodDelete {
				ms = slices.DeleteFunc(ms, func(m any) bool { return m.(obj)["id"] == rest[4] })
			} else {
				m := decode(r)
				m["id"] = f.id("mapper")
				ms = append(ms, m)
			}
			s["protocolMappers"] = ms
		}
	case rest[0] == "client-policies" && r.Method == http.MethodGet:
		writeJSON(w, map[string]obj{"policies": realm.policies, "profiles": realm.profiles}[rest[1]])
	case rest[0] == "client-policies":
		if rest[1] == "policies" {
			realm.policies = decode(r)
		} else {
			realm.profiles = decode(r)
		}
	case rest[0] == "clients":
		f.clients(w, r, realm, rest[1:], q)
	case rest[0] == "users" && len(rest) == 2 && rest[1] == "profile":
		if r.Method == http.MethodPut {
			realm.profile = decode(r)
		}
		writeJSON(w, realm.profile)
	case rest[0] == "users" && len(rest) == 1 && r.Method == http.MethodGet:
		out := []obj{}
		for _, u := range realm.users {
			if q.Get("username") != "" && u.rep["username"] == q.Get("username") {
				out = append(out, u.rep)
			}
			if k, v, ok := strings.Cut(q.Get("q"), ":"); ok {
				if attrs, _ := u.rep["attributes"].(obj); attrs != nil {
					if vs, _ := attrs[k].([]any); len(vs) > 0 && vs[0] == v {
						out = append(out, u.rep)
					}
				}
			}
		}
		writeJSON(w, out)
	case rest[0] == "users" && len(rest) == 1:
		rep := decode(r)
		if attrs, _ := rep["attributes"].(obj); len(attrs) > 0 && realm.profile["unmanagedAttributePolicy"] != "ADMIN_EDIT" {
			delete(rep, "attributes") // the user profile drops unmanaged attributes
		}
		id := f.id("user")
		rep["id"] = id
		pr := &principal{rep: rep, clientRoles: map[string][]string{}}
		realm.users[id] = pr
		w.Header().Set("Location", "http://kc/admin/realms/"+realm.name+"/users/"+id)
		w.WriteHeader(http.StatusCreated)
	case rest[0] == "users":
		u, ok := realm.users[rest[1]]
		if !ok {
			notFound()
			return
		}
		switch {
		case len(rest) == 2 && r.Method == http.MethodPut:
			rep := decode(r)
			rep["id"] = rest[1]
			u.rep = rep
		case len(rest) == 2 && r.Method == http.MethodDelete:
			delete(realm.users, rest[1])
		case rest[2] == "reset-password":
			u.rep["password-set"] = true
		case rest[2] == "role-mappings":
			f.roleMappings(w, r, realm, u, rest[3:])
		}
	case rest[0] == "groups" && len(rest) == 1 && r.Method == http.MethodGet:
		out := []obj{}
		for _, g := range realm.groups {
			out = append(out, g.rep)
		}
		writeJSON(w, out)
	case rest[0] == "groups" && len(rest) == 1:
		rep := decode(r)
		id := f.id("group")
		rep["id"], rep["path"] = id, "/"+rep["name"].(string)
		realm.groups[id] = &principal{rep: rep, clientRoles: map[string][]string{}}
		w.Header().Set("Location", "http://kc/admin/realms/"+realm.name+"/groups/"+id)
		w.WriteHeader(http.StatusCreated)
	case rest[0] == "groups":
		g, ok := realm.groups[rest[1]]
		if !ok {
			notFound()
			return
		}
		switch {
		case len(rest) == 2 && r.Method == http.MethodGet:
			writeJSON(w, g.rep)
		case len(rest) == 2 && r.Method == http.MethodDelete:
			delete(realm.groups, rest[1])
		default:
			f.roleMappings(w, r, realm, g, rest[3:])
		}
	default:
		notFound()
	}
}

func (f *fullKC) clients(w http.ResponseWriter, r *http.Request, realm *kcRealm, rest []string, q map[string][]string) {
	if len(rest) == 0 {
		if r.Method == http.MethodGet {
			out := []obj{}
			if c := realm.clientByID(strings.Join(q["clientId"], "")); c != nil {
				rep := obj{}
				for k, v := range c.rep {
					rep[k] = v
				}
				var ds []string
				for _, id := range c.defaults {
					for _, s := range realm.scopes {
						if s["id"] == id {
							ds = append(ds, s["name"].(string))
						}
					}
				}
				rep["defaultClientScopes"] = ds
				out = append(out, rep)
			}
			writeJSON(w, out)
			return
		}
		c := f.addClient(realm, decode(r))
		w.Header().Set("Location", "http://kc/admin/realms/"+realm.name+"/clients/"+c.rep["id"].(string))
		w.WriteHeader(http.StatusCreated)
		return
	}
	c, ok := realm.clients[rest[0]]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch {
	case len(rest) == 1 && r.Method == http.MethodPut:
		rep := decode(r)
		if rep["serviceAccountsEnabled"] == true && c.saUser == "" {
			c.saUser = f.id("user")
			realm.users[c.saUser] = &principal{rep: obj{"id": c.saUser, "username": "service-account-x"}, clientRoles: map[string][]string{}}
		}
		c.rep = rep
	case len(rest) == 1 && r.Method == http.MethodDelete:
		delete(realm.clients, rest[0])
	case rest[1] == "client-secret" && len(rest) == 2 && r.Method == http.MethodGet:
		writeJSON(w, obj{"value": c.secret})
	case rest[1] == "client-secret" && len(rest) == 2:
		c.secret = f.id("secret")
		writeJSON(w, obj{"value": c.secret})
	case rest[1] == "default-client-scopes":
		if r.Method == http.MethodPut && !slices.Contains(c.defaults, rest[2]) {
			c.defaults = append(c.defaults, rest[2])
		}
		if r.Method == http.MethodDelete {
			if !slices.Contains(c.defaults, rest[2]) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			c.defaults = slices.DeleteFunc(c.defaults, func(s string) bool { return s == rest[2] })
		}
	case rest[1] == "service-account-user":
		writeJSON(w, obj{"id": c.saUser})
	case rest[1] == "roles":
		if !slices.Contains(c.roles, rest[2]) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, obj{"id": "crole-" + rest[2], "name": rest[2]})
	case rest[1] == "authz":
		f.authz(w, r, realm, rest[3:], q)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fullKC) authz(w http.ResponseWriter, r *http.Request, realm *kcRealm, rest []string, q map[string][]string) {
	name := strings.Join(q["name"], "")
	switch {
	case rest[0] == "permission" && len(rest) == 1:
		out := []obj{}
		for _, p := range realm.perms {
			if name == "" || p["name"] == name {
				out = append(out, obj{"id": p["id"], "name": p["name"], "type": "scope"})
			}
		}
		writeJSON(w, out)
	case rest[0] == "permission" && rest[1] == "scope" && len(rest) == 2:
		p := decode(r)
		p["id"] = f.id("perm")
		realm.perms[p["id"].(string)] = p
		writeJSON(w, p)
	case rest[0] == "permission" && rest[1] == "scope":
		if r.Method == http.MethodPut {
			realm.perms[rest[2]] = decode(r)
		}
		writeJSON(w, realm.perms[rest[2]])
	case rest[0] == "permission" && len(rest) == 2:
		delete(realm.perms, rest[1])
	case rest[0] == "permission" && rest[2] == "resources":
		out := []obj{}
		// A permission without resources covers every resource of its type.
		ids, _ := realm.perms[rest[1]]["resources"].([]any)
		for _, id := range ids {
			out = append(out, obj{"_id": "res-" + id.(string), "name": id})
		}
		writeJSON(w, out)
	case rest[0] == "permission" && rest[2] == "scopes":
		out := []obj{}
		for _, s := range realm.perms[rest[1]]["scopes"].([]any) {
			out = append(out, obj{"id": "sc", "name": s})
		}
		writeJSON(w, out)
	case rest[0] == "policy" && len(rest) == 3 && rest[2] == "associatedPolicies":
		out := []obj{}
		for _, id := range realm.perms[rest[1]]["policies"].([]any) {
			out = append(out, realm.authzPol[id.(string)])
		}
		writeJSON(w, out)
	case rest[0] == "policy" && len(rest) == 1:
		out := []obj{}
		for _, p := range realm.authzPol {
			if p["name"] == name {
				out = append(out, p)
			}
		}
		writeJSON(w, out)
	case rest[0] == "policy" && rest[1] == "user":
		p := decode(r)
		p["id"] = f.id("pol")
		realm.authzPol[p["id"].(string)] = p
		writeJSON(w, p)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type memStore struct{ m map[string]storage.Secret }

func (s *memStore) Read(_ context.Context, p string) (*storage.Secret, error) {
	v, ok := s.m[p]
	if !ok {
		return nil, nil
	}
	return &v, nil
}

func (s *memStore) Write(_ context.Context, p string, v storage.Secret) error { s.m[p] = v; return nil }

func (s *memStore) Create(_ context.Context, p string, v storage.Secret) error {
	if _, ok := s.m[p]; ok {
		return sso.ErrExists
	}
	s.m[p] = v
	return nil
}

type memSecrets map[string]map[string]string

func (m memSecrets) PutSecret(_ context.Context, ns, name string, d map[string]string) error {
	m[ns+"/"+name] = d
	return nil
}

func (m memSecrets) Secret(_ context.Context, ns, name string) (map[string]string, error) {
	return m[ns+"/"+name], nil
}

func (m memSecrets) DeleteSecret(_ context.Context, ns, name string) error {
	delete(m, ns+"/"+name)
	return nil
}

// The sso job through the real client against the fake: a first run
// configures everything, a second run changes nothing, and switching the
// conformance runner off removes its client and permissions.
func TestSSOJobThroughTheAdminAPI(t *testing.T) {
	f := newFullKC()
	srv := httptest.NewServer(f)
	defer srv.Close()
	conn := keycloak.Connector{BaseURL: srv.URL, HTTP: srv.Client()}
	store := &memStore{m: map[string]storage.Secret{}}
	secrets := memSecrets{}
	cfg := sso.Config{Zone: "lab1.example.org", AdminEmail: "admin@example.org", AdminName: "Lab Administrator",
		TempAdminUser: "temp-admin", TempAdminPassword: "pw", Conformance: true, Secrets: secrets,
		Now: func() time.Time { return time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC) }}
	ctx := context.Background()

	first, err := sso.Run(ctx, cfg, conn, store)
	if err != nil {
		t.Fatalf("first run: %v (changes %v)", err, first.Changed)
	}
	o := f.realms[sso.RealmName]
	if o == nil || o.clientByID("officina-bootloader") == nil || o.clientByID(sso.ConformanceClient) == nil {
		t.Fatal("realm officina or its clients missing")
	}
	// Group smoke, the clients, the first administrator; nothing on the
	// platform groups.
	if len(o.perms) != 3 {
		t.Errorf("%d permissions, want 3", len(o.perms))
	}
	// The stable smoke users: one per platform role and one without a role,
	// created in their groups.
	smokeUsers := func() map[string][]any {
		out := map[string][]any{}
		for _, u := range o.users {
			if name, _ := u.rep["username"].(string); strings.HasPrefix(name, "smoke-") {
				groups, _ := u.rep["groups"].([]any)
				out[name] = groups
			}
		}
		return out
	}
	if got := smokeUsers(); len(got) != len(sso.PlatformRoles)+1 || len(got["smoke-officina-viewer"]) != 2 || len(got["smoke-norole"]) != 1 {
		t.Errorf("smoke users %v", got)
	}
	if len(secrets["officina-conformance/officina-conformance-smoke-users"]) != len(sso.PlatformRoles)+1 {
		t.Error("smoke users' Secret missing")
	}
	if store.m[sso.FirstAdminPath].Data["password"] == "" || secrets["officina-conformance/officina-conformance-keycloak"]["clientSecret"] == "" {
		t.Error("hand-over or conformance Secret missing")
	}
	var admins int
	for _, u := range o.users {
		if attrs, _ := u.rep["attributes"].(obj); attrs != nil && attrs[sso.FirstAdminAttribute] != nil {
			admins++
		}
	}
	if admins != 1 {
		t.Errorf("%d first administrators, want 1 (unmanaged attributes must be kept)", admins)
	}

	second, err := sso.Run(ctx, cfg, conn, store)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if second.Changes != 0 {
		t.Errorf("second run changes %d: %v", second.Changes, second.Changed)
	}

	cfg.Conformance = false
	off, err := sso.Run(ctx, cfg, conn, store)
	if err != nil {
		t.Fatalf("conformance off: %v", err)
	}
	if o.clientByID(sso.ConformanceClient) != nil || len(o.perms) != 0 || secrets["officina-conformance/officina-conformance-keycloak"] != nil {
		t.Errorf("conformance leftovers after %v", off.Changed)
	}
	if got := smokeUsers(); len(got) != 0 || secrets["officina-conformance/officina-conformance-smoke-users"] != nil {
		t.Errorf("smoke users left after %v: %v", off.Changed, got)
	}

	if _, err := sso.RotateBreakGlass(ctx, cfg, conn, store); err != nil {
		t.Errorf("break-glass rotation: %v", err)
	}
	var out strings.Builder
	if err := sso.IssueBreakGlass(ctx, cfg, conn, store, &out); err != nil || strings.TrimSpace(out.String()) == "" {
		t.Errorf("break-glass issue: %v", err)
	}
}

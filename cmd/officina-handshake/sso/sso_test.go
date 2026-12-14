// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

const (
	zone          = "lab1.example.org"
	tempAdmin     = "temp-admin"
	tempAdminPass = "temporary-admin-password"
	adminEmail    = "admin@example.org"
	adminName     = "Lab Administrator"
)

var now = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

var platformRoles = []string{
	"officina-admin", "officina-tenant-admin", "officina-integrator", "officina-developer",
	"officina-sim-engineer", "officina-viewer", "officina-auditor", "officina-ci",
}

// fakeRealm is one realm of the fake identity provider.
type fakeRealm struct {
	realm     sso.Realm
	groups    map[string]sso.Group
	clients   map[string]sso.Client
	secrets   map[string]string
	users     map[string]sso.User
	passwords map[string]string
	temporary map[string]bool
	lastLogin map[string]time.Time
	// logins are every stored login per user, for LoginsSince.
	logins map[string][]time.Time
	// permissions are the fine-grained admin permissions, by name.
	permissions map[string]sso.AdminPermission
}

func newRealm(name string) *fakeRealm {
	return &fakeRealm{
		realm: sso.Realm{Name: name, Enabled: true}, groups: map[string]sso.Group{},
		clients: map[string]sso.Client{}, secrets: map[string]string{}, users: map[string]sso.User{},
		passwords: map[string]string{}, temporary: map[string]bool{}, lastLogin: map[string]time.Time{},
		permissions: map[string]sso.AdminPermission{},
	}
}

// fakeKeycloak is an in-memory identity provider admin API. Realm master
// starts with the operator's temporary administrator.
type fakeKeycloak struct {
	realms      map[string]*fakeRealm
	connections []string
	seq         int
	// secretSeq makes every generated client secret distinct.
	secretSeq int
	// reorder makes the getters return lists reversed and empty lists
	// left out or empty instead of nil, as the real API does.
	reorder bool
}

func newKeycloak() *fakeKeycloak {
	k := &fakeKeycloak{realms: map[string]*fakeRealm{"master": newRealm("master")}}
	m := k.realms["master"]
	m.users["u0"] = sso.User{ID: "u0", Username: tempAdmin, Enabled: true}
	m.passwords["u0"] = tempAdminPass
	return k
}

func (k *fakeKeycloak) AsUser(_ context.Context, username, password string) (sso.Admin, error) {
	m := k.realms["master"]
	for id, u := range m.users {
		if u.Username == username && m.passwords[id] == password {
			k.connections = append(k.connections, "user:"+username)
			return &fakeAdmin{k: k}, nil
		}
	}
	return nil, errors.New("401 invalid user credentials")
}

func (k *fakeKeycloak) AsClient(_ context.Context, clientID, secret string) (sso.Admin, error) {
	m := k.realms["master"]
	if c, ok := m.clients[clientID]; ok && c.ServiceAccount && m.secrets[clientID] == secret && secret != "" {
		k.connections = append(k.connections, "client:"+clientID)
		return &fakeAdmin{k: k}, nil
	}
	return nil, errors.New("401 invalid client credentials")
}

type fakeAdmin struct{ k *fakeKeycloak }

func (a *fakeAdmin) realm(name string) (*fakeRealm, error) {
	r, ok := a.k.realms[name]
	if !ok {
		return nil, fmt.Errorf("realm %s not found", name)
	}
	return r, nil
}

func (a *fakeAdmin) Realm(_ context.Context, name string) (*sso.Realm, error) {
	r, ok := a.k.realms[name]
	if !ok {
		return nil, nil
	}
	c := r.realm
	if a.k.reorder {
		c = reorderRealm(c)
	}
	return &c, nil
}

func (a *fakeAdmin) PutRealm(_ context.Context, r sso.Realm) error {
	fr, ok := a.k.realms[r.Name]
	if !ok {
		fr = newRealm(r.Name)
		a.k.realms[r.Name] = fr
	}
	fr.realm = r
	return nil
}

func (a *fakeAdmin) Group(_ context.Context, realm, name string) (*sso.Group, error) {
	r, err := a.realm(realm)
	if err != nil {
		return nil, err
	}
	g, ok := r.groups[name]
	if !ok {
		return nil, nil
	}
	if a.k.reorder {
		g = reorderGroup(g)
	}
	return &g, nil
}

func (a *fakeAdmin) Groups(_ context.Context, realm string) ([]sso.Group, error) {
	r, err := a.realm(realm)
	if err != nil {
		return nil, err
	}
	return slices.Collect(maps.Values(r.groups)), nil
}

func (a *fakeAdmin) PutGroup(_ context.Context, realm string, g sso.Group) error {
	r, err := a.realm(realm)
	if err != nil {
		return err
	}
	r.groups[g.Name] = g
	return nil
}

func (a *fakeAdmin) Client(_ context.Context, realm, clientID string) (*sso.Client, error) {
	r, err := a.realm(realm)
	if err != nil {
		return nil, err
	}
	c, ok := r.clients[clientID]
	if !ok {
		return nil, nil
	}
	if a.k.reorder {
		c = reorderClient(c)
	}
	return &c, nil
}

func (a *fakeAdmin) PutClient(_ context.Context, realm string, c sso.Client) error {
	r, err := a.realm(realm)
	if err != nil {
		return err
	}
	_, existed := r.clients[c.ClientID]
	r.clients[c.ClientID] = c
	if !existed && !c.Public {
		a.k.secretSeq++
		r.secrets[c.ClientID] = fmt.Sprintf("generated-secret-%02d-%s", a.k.secretSeq, strings.Repeat("x", 20))
	}
	if c.ServiceAccount {
		id := "sa-" + c.ClientID
		r.users[id] = sso.User{ID: id, Username: "service-account-" + c.ClientID, Enabled: true}
	}
	return nil
}

func (a *fakeAdmin) DeleteClient(_ context.Context, realm, clientID string) error {
	r, err := a.realm(realm)
	if err != nil {
		return err
	}
	delete(r.clients, clientID)
	delete(r.secrets, clientID)
	delete(r.users, "sa-"+clientID)
	return nil
}

func (a *fakeAdmin) DeleteGroup(_ context.Context, realm, name string) error {
	r, err := a.realm(realm)
	if err != nil {
		return err
	}
	delete(r.groups, name)
	return nil
}

func (a *fakeAdmin) AdminPermissions(_ context.Context, realm string) ([]sso.AdminPermission, error) {
	r, err := a.realm(realm)
	if err != nil {
		return nil, err
	}
	if !r.realm.AdminPermissionsEnabled {
		return nil, nil
	}
	return slices.Collect(maps.Values(r.permissions)), nil
}

func (a *fakeAdmin) PutAdminPermission(_ context.Context, realm string, p sso.AdminPermission) error {
	r, err := a.realm(realm)
	if err != nil {
		return err
	}
	if !r.realm.AdminPermissionsEnabled {
		return errors.New("fine-grained admin permissions are not enabled")
	}
	r.permissions[p.Name] = p
	return nil
}

func (a *fakeAdmin) DeleteAdminPermission(_ context.Context, realm, name string) error {
	r, err := a.realm(realm)
	if err != nil {
		return err
	}
	delete(r.permissions, name)
	return nil
}

func (a *fakeAdmin) ClientSecret(_ context.Context, realm, clientID string) (string, error) {
	r, err := a.realm(realm)
	if err != nil {
		return "", err
	}
	return r.secrets[clientID], nil
}

func (a *fakeAdmin) RegenerateClientSecret(_ context.Context, realm, clientID string) (string, error) {
	r, err := a.realm(realm)
	if err != nil {
		return "", err
	}
	a.k.secretSeq++
	r.secrets[clientID] = fmt.Sprintf("regenerated-secret-%02d-%s", a.k.secretSeq, strings.Repeat("y", 20))
	return r.secrets[clientID], nil
}

func (a *fakeAdmin) UserByUsername(_ context.Context, realm, username string) (*sso.User, error) {
	r, err := a.realm(realm)
	if err != nil {
		return nil, err
	}
	for _, u := range r.users {
		if u.Username == username {
			return &u, nil
		}
	}
	return nil, nil
}

func (a *fakeAdmin) UsersByAttribute(_ context.Context, realm, key, value string) ([]sso.User, error) {
	r, err := a.realm(realm)
	if err != nil {
		return nil, err
	}
	var out []sso.User
	for _, u := range r.users {
		if u.Attributes[key] == value {
			out = append(out, u)
		}
	}
	return out, nil
}

func (a *fakeAdmin) PutUser(_ context.Context, realm string, u sso.User) (sso.User, error) {
	r, err := a.realm(realm)
	if err != nil {
		return sso.User{}, err
	}
	if u.ID == "" {
		a.k.seq++
		u.ID = fmt.Sprintf("u%d", a.k.seq)
	}
	r.users[u.ID] = u
	return u, nil
}

func (a *fakeAdmin) DeleteUser(_ context.Context, realm, id string) error {
	r, err := a.realm(realm)
	if err != nil {
		return err
	}
	delete(r.users, id)
	delete(r.passwords, id)
	return nil
}

func (a *fakeAdmin) SetPassword(_ context.Context, realm, userID, password string, temporary bool) error {
	r, err := a.realm(realm)
	if err != nil {
		return err
	}
	if _, ok := r.users[userID]; !ok {
		return fmt.Errorf("user %s not found", userID)
	}
	r.passwords[userID] = password
	r.temporary[userID] = temporary
	return nil
}

func (a *fakeAdmin) LastLogin(_ context.Context, realm, userID string) (time.Time, error) {
	r, err := a.realm(realm)
	if err != nil {
		return time.Time{}, err
	}
	return r.lastLogin[userID], nil
}

func (a *fakeAdmin) LoginsSince(_ context.Context, realm, userID string, since time.Time) ([]time.Time, error) {
	r, err := a.realm(realm)
	if err != nil {
		return nil, err
	}
	var out []time.Time
	for _, t := range r.logins[userID] {
		if t.After(since) {
			out = append(out, t)
		}
	}
	return out, nil
}

// fakeStore is the secret store: KV entries with custom metadata.
type fakeStore struct {
	entries map[string]storage.Secret
	writes  []string
	creates []string
}

func newStore() *fakeStore { return &fakeStore{entries: map[string]storage.Secret{}} }

func (s *fakeStore) Read(_ context.Context, path string) (*storage.Secret, error) {
	e, ok := s.entries[path]
	if !ok {
		return nil, nil
	}
	return &e, nil
}

func (s *fakeStore) Write(_ context.Context, path string, e storage.Secret) error {
	s.entries[path] = e
	s.writes = append(s.writes, path)
	return nil
}

func (s *fakeStore) Create(_ context.Context, path string, e storage.Secret) error {
	if _, ok := s.entries[path]; ok {
		return sso.ErrExists
	}
	s.entries[path] = e
	s.creates = append(s.creates, path)
	return nil
}

type env struct {
	kc    *fakeKeycloak
	store *fakeStore
	log   *bytes.Buffer
	cfg   sso.Config
}

func newEnv() *env {
	e := &env{kc: newKeycloak(), store: newStore(), log: &bytes.Buffer{}}
	e.cfg = sso.Config{
		Zone: zone, AdminEmail: adminEmail, AdminName: adminName,
		TempAdminUser: tempAdmin, TempAdminPassword: tempAdminPass,
		Now: func() time.Time { return now }, Log: e.log,
	}
	return e
}

func (e *env) run(t *testing.T) sso.Result {
	t.Helper()
	res, err := sso.Run(context.Background(), e.cfg, e.kc, e.store)
	if err != nil {
		t.Fatalf("sso run: %v", err)
	}
	return res
}

func (e *env) realm(name string) *fakeRealm { return e.kc.realms[name] }

func userByName(r *fakeRealm, name string) (sso.User, bool) {
	for _, u := range r.users {
		if u.Username == name {
			return u, true
		}
	}
	return sso.User{}, false
}

// secretsIn returns every value that must never appear in a log.
func (e *env) secretsIn() []string {
	var out []string
	for _, r := range e.kc.realms {
		for _, s := range r.secrets {
			out = append(out, s)
		}
		for _, p := range r.passwords {
			out = append(out, p)
		}
	}
	for _, s := range e.store.entries {
		for _, v := range s.Data {
			if len(v) >= 8 {
				out = append(out, v)
			}
		}
	}
	return out
}

func (e *env) requireNoSecretInLog(t *testing.T) {
	t.Helper()
	for _, s := range e.secretsIn() {
		if strings.Contains(e.log.String(), s) {
			t.Errorf("the log contains a secret value (%d characters)", len(s))
		}
	}
}

// The temporary administrator is used once: it creates handshake's own
// client and the break-glass user in master and is then deleted.
func TestBootstrapWithTheTemporaryAdministrator(t *testing.T) {
	e := newEnv()
	e.run(t)
	m := e.realm("master")
	if len(e.kc.connections) < 2 || e.kc.connections[0] != "user:"+tempAdmin {
		t.Fatalf("connections %v, want the temporary administrator first", e.kc.connections)
	}
	for _, c := range e.kc.connections[1:] {
		if c != "client:"+sso.HandshakeClient {
			t.Errorf("connection %s after the bootstrap, want only handshake's client", c)
		}
	}
	if _, ok := userByName(m, tempAdmin); ok {
		t.Error("the temporary administrator was not deleted")
	}
	c, ok := m.clients[sso.HandshakeClient]
	if !ok || c.Public || !c.ServiceAccount || c.StandardFlow || c.DeviceGrant || c.DirectAccessGrants {
		t.Errorf("handshake client in master %+v, want confidential with only the service account", c)
	}
	hc := e.store.entries[sso.HandshakeClientPath]
	if hc.Data["clientSecret"] != m.secrets[sso.HandshakeClient] || hc.Metadata["rotatedAt"] == "" {
		t.Errorf("handshake client secret not stored at %s with rotatedAt", sso.HandshakeClientPath)
	}
	bg, ok := userByName(m, sso.BreakGlassUser)
	if !ok || !bg.Enabled {
		t.Fatal("no break-glass user in master")
	}
	pw := m.passwords[bg.ID]
	if len(pw) != 64 || m.temporary[bg.ID] {
		t.Errorf("break-glass password: %d characters, temporary %v; want 64, permanent", len(pw), m.temporary[bg.ID])
	}
	if e.store.entries[sso.BreakGlassPath].Data["password"] != pw {
		t.Errorf("break-glass password not only in %s", sso.BreakGlassPath)
	}
	e.requireNoSecretInLog(t)

	// A second run needs no temporary administrator any more.
	e.cfg.TempAdminUser, e.cfg.TempAdminPassword = "", ""
	before := len(e.kc.connections)
	res := e.run(t)
	if res.Changes != 0 {
		t.Errorf("second run changes %d (%v), want 0", res.Changes, res.Changed)
	}
	for _, c := range e.kc.connections[before:] {
		if c != "client:"+sso.HandshakeClient {
			t.Errorf("second run connected as %s", c)
		}
	}
}

func TestRealmRolesGroupsClaimAndEvents(t *testing.T) {
	e := newEnv()
	e.run(t)
	r := e.realm(sso.RealmName)
	if r == nil {
		t.Fatal("realm officina missing")
	}
	if !slices.Equal(sortedCopy(r.realm.Roles), sortedCopy(platformRoles)) {
		t.Errorf("realm roles %v, want the eight platform roles", r.realm.Roles)
	}
	for _, role := range platformRoles {
		g, ok := r.groups[role]
		if !ok || !slices.Equal(g.RealmRoles, []string{role}) {
			t.Errorf("group /%s %+v, want realm role %s", role, g, role)
		}
	}
	if !r.realm.LoginEvents || !r.realm.AdminEvents || !r.realm.AdminEventDetails {
		t.Errorf("realm officina events: login %v, admin %v, details %v", r.realm.LoginEvents, r.realm.AdminEvents, r.realm.AdminEventDetails)
	}
	m := e.realm("master")
	if !m.realm.LoginEvents || !m.realm.AdminEvents {
		t.Errorf("realm master events: login %v, admin %v", m.realm.LoginEvents, m.realm.AdminEvents)
	}
	var groups *sso.ClientScope
	for i, s := range r.realm.Scopes {
		if s.GroupsClaim {
			groups = &r.realm.Scopes[i]
		}
	}
	if groups == nil || groups.FullGroupPath || !groups.IDToken || !groups.AccessToken {
		t.Fatalf("groups claim scope %+v, want group names without the leading / in ID and access tokens", groups)
	}
	for id, c := range r.clients {
		if !slices.Contains(c.DefaultScopes, groups.Name) {
			t.Errorf("client %s lacks the groups scope", id)
		}
	}
}

// Group /officina-admin administers realm officina in the console, and
// nothing else gets console or master rights.
func TestConsoleAdministrationMapping(t *testing.T) {
	e := newEnv()
	e.run(t)
	r := e.realm(sso.RealmName)
	for name, g := range r.groups {
		rm := g.ClientRoles["realm-management"]
		if name == "officina-admin" {
			if !slices.Equal(rm, []string{"realm-admin"}) || len(g.ClientRoles) != 1 {
				t.Errorf("group /officina-admin client roles %v, want exactly realm-management realm-admin", g.ClientRoles)
			}
			continue
		}
		if len(rm) > 0 {
			t.Errorf("group /%s holds realm-management roles %v", name, rm)
		}
	}
	// Realm master holds only handshake's service account and break-glass;
	// no user or group of realm officina gets a role there.
	m := e.realm("master")
	var names []string
	for _, u := range m.users {
		names = append(names, u.Username)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{sso.BreakGlassUser, "service-account-" + sso.HandshakeClient}) {
		t.Errorf("users of realm master %v", names)
	}
	if len(m.groups) != 0 {
		t.Errorf("groups in realm master: %v", slices.Collect(maps.Keys(m.groups)))
	}
	for id, c := range m.clients {
		if id != sso.HandshakeClient {
			t.Errorf("unexpected client %s in realm master", id)
		}
		if !slices.Equal(c.ServiceAccountRealmRoles, []string{"admin"}) {
			t.Errorf("handshake service account roles in master %v, want [admin]", c.ServiceAccountRealmRoles)
		}
	}
}

func TestClients(t *testing.T) {
	e := newEnv()
	e.run(t)
	r := e.realm(sso.RealmName)
	want := map[string]struct {
		public, pkce, standard, device bool
		redirects                      []string
		lifespan                       int
	}{
		"argocd":              {true, true, true, false, []string{"https://argocd." + zone + "/auth/callback", "http://localhost:8085/auth/callback"}, 0},
		"argo-workflows":      {false, false, true, false, []string{"https://workflows." + zone + "/oauth2/callback"}, 0},
		"harbor":              {false, false, true, false, []string{"https://harbor." + zone + "/c/oidc/callback"}, 0},
		"openbao":             {false, false, true, false, []string{"https://bao." + zone + "/ui/vault/auth/oidc/oidc/callback", "http://localhost:8250/oidc/callback"}, 0},
		"officina-bootloader": {true, false, false, true, nil, 300},
		// officina-conformance exists only on labs with conformance enabled
		// (conformance_test.go).
	}
	for id, w := range want {
		c, ok := r.clients[id]
		if !ok {
			t.Errorf("client %s missing", id)
			continue
		}
		if c.Public != w.public || c.PKCE != w.pkce || c.StandardFlow != w.standard || c.DeviceGrant != w.device {
			t.Errorf("client %s: public %v pkce %v standard %v device %v", id, c.Public, c.PKCE, c.StandardFlow, c.DeviceGrant)
		}
		if c.ServiceAccount || c.DirectAccessGrants {
			t.Errorf("client %s has a service account or direct access grants", id)
		}
		if !slices.Equal(sortedCopy(c.RedirectURIs), sortedCopy(w.redirects)) {
			t.Errorf("client %s redirect URIs %v, want %v", id, c.RedirectURIs, w.redirects)
		}
		if c.AccessTokenLifespan != w.lifespan {
			t.Errorf("client %s access token lifespan %d, want %d", id, c.AccessTokenLifespan, w.lifespan)
		}
		if c.Public && r.secrets[id] != "" {
			t.Errorf("public client %s has a client secret", id)
		}
	}
	if len(r.clients) != len(want) {
		t.Errorf("clients of realm officina %v", slices.Collect(maps.Keys(r.clients)))
	}
	// The audience scope of the Kubernetes API, added to the deployer's tokens.
	var kube *sso.ClientScope
	for i, s := range r.realm.Scopes {
		if s.Audience == "kubernetes" {
			kube = &r.realm.Scopes[i]
		}
	}
	if kube == nil || !slices.Contains(r.clients["officina-bootloader"].DefaultScopes, kube.Name) {
		t.Errorf("kubernetes audience scope %+v not a default scope of officina-bootloader", kube)
	}
	// Confidential clients: secret in the secret store with rotatedAt.
	for _, id := range []string{"argo-workflows", "harbor", "openbao"} {
		s := e.store.entries["kv/officina/sso/"+id]
		if s.Data["clientSecret"] == "" || s.Data["clientSecret"] != r.secrets[id] {
			t.Errorf("kv/officina/sso/%s does not hold the client secret", id)
		}
		if _, err := time.Parse(time.RFC3339, s.Metadata["rotatedAt"]); err != nil {
			t.Errorf("kv/officina/sso/%s rotatedAt %q", id, s.Metadata["rotatedAt"])
		}
	}
	e.requireNoSecretInLog(t)
}

// A client secret is regenerated only when the stored copy is missing or
// differs.
func TestClientSecretRegeneratedOnlyWhenTheCopyDiffers(t *testing.T) {
	e := newEnv()
	e.run(t)
	before := e.realm(sso.RealmName).secrets["harbor"]
	e.store.entries["kv/officina/sso/harbor"] = storage.Secret{Data: map[string]string{"clientSecret": "stale"}, Metadata: map[string]string{"rotatedAt": now.Format(time.RFC3339)}}
	res := e.run(t)
	after := e.realm(sso.RealmName).secrets["harbor"]
	if after == before || e.store.entries["kv/officina/sso/harbor"].Data["clientSecret"] != after {
		t.Error("a differing copy did not regenerate and store the secret")
	}
	if res.Changes != 1 {
		t.Errorf("changes %d (%v), want 1", res.Changes, res.Changed)
	}
	if e.realm(sso.RealmName).secrets["argo-workflows"] == "" || e.run(t).Changes != 0 {
		t.Error("a run with matching copies changed something")
	}
}

func TestSecretRotationClientPolicy(t *testing.T) {
	e := newEnv()
	e.run(t)
	for _, name := range []string{sso.RealmName, "master"} {
		r := e.realm(name)
		found := false
		for _, p := range r.realm.ClientPolicies {
			if !slices.Contains(p.Conditions, "client-access-type:confidential") {
				continue
			}
			for _, ex := range p.Executors {
				if ex.Provider == "secret-rotation" && ex.Config["rotated-expiration-period"] == "86400" {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("realm %s: no client policy with executor secret-rotation (grace 86400 s) for every confidential client: %+v", name, r.realm.ClientPolicies)
		}
	}
}

func TestFirstAdministrator(t *testing.T) {
	e := newEnv()
	e.run(t)
	r := e.realm(sso.RealmName)
	users, _ := (&fakeAdmin{k: e.kc}).UsersByAttribute(context.Background(), sso.RealmName, sso.FirstAdminAttribute, "true")
	if len(users) != 1 {
		t.Fatalf("first administrators %d, want 1", len(users))
	}
	u := users[0]
	if u.Email != adminEmail || u.DisplayName != adminName || !slices.Equal(u.Groups, []string{"officina-admin"}) ||
		!slices.Equal(u.RequiredActions, []string{"UPDATE_PASSWORD"}) {
		t.Errorf("first administrator %+v", u)
	}
	pw := r.passwords[u.ID]
	if pw == "" || !r.temporary[u.ID] {
		t.Error("the first administrator has no one-time password")
	}
	ho := e.store.entries[sso.FirstAdminPath]
	if ho.Data["password"] != pw || !slices.Equal(e.store.creates, []string{sso.FirstAdminPath}) {
		t.Errorf("one-time password not created once at %s (creates %v)", sso.FirstAdminPath, e.store.creates)
	}
	if slices.Contains(e.store.writes, sso.FirstAdminPath) {
		t.Error("the hand-over entry was written, not created")
	}
	e.requireNoSecretInLog(t)

	// The deployer destroys the hand-over entry; a later run writes no new
	// password and creates no second user.
	delete(e.store.entries, sso.FirstAdminPath)
	if res := e.run(t); res.Changes != 0 {
		t.Errorf("second run changes %d (%v), want 0", res.Changes, res.Changed)
	}
	if _, ok := e.store.entries[sso.FirstAdminPath]; ok || len(e.store.creates) != 1 {
		t.Error("the one-time password was written again for an existing user")
	}
	if r.passwords[u.ID] != pw {
		t.Error("the first administrator's password was reset")
	}
}

// The hand-over entry is never overwritten, even when it exists.
func TestHandoverEntryNeverOverwritten(t *testing.T) {
	e := newEnv()
	e.store.entries[sso.FirstAdminPath] = storage.Secret{Data: map[string]string{"password": "earlier"}}
	if _, err := sso.Run(context.Background(), e.cfg, e.kc, e.store); err == nil {
		t.Fatal("run succeeded although the hand-over entry exists and could not be created")
	}
	if e.store.entries[sso.FirstAdminPath].Data["password"] != "earlier" {
		t.Error("the hand-over entry was overwritten")
	}
}

func TestFirstAdministratorContactUpdate(t *testing.T) {
	e := newEnv()
	e.run(t)
	a := &fakeAdmin{k: e.kc}
	before, _ := a.UsersByAttribute(context.Background(), sso.RealmName, sso.FirstAdminAttribute, "true")
	pw := e.realm(sso.RealmName).passwords[before[0].ID]
	creates := len(e.store.creates)

	e.cfg.AdminEmail, e.cfg.AdminName = "new-admin@example.org", "New Administrator"
	res := e.run(t)
	after, _ := a.UsersByAttribute(context.Background(), sso.RealmName, sso.FirstAdminAttribute, "true")
	if len(after) != 1 || after[0].ID != before[0].ID || after[0].Username != before[0].Username {
		t.Fatalf("users after the update %+v, want the same user", after)
	}
	if after[0].Email != "new-admin@example.org" || after[0].DisplayName != "New Administrator" {
		t.Errorf("email and name not updated: %+v", after[0])
	}
	if !slices.Equal(after[0].RequiredActions, before[0].RequiredActions) {
		t.Errorf("required actions changed: %v", after[0].RequiredActions)
	}
	if e.realm(sso.RealmName).passwords[before[0].ID] != pw || len(e.store.creates) != creates {
		t.Error("the update set a password or wrote a hand-over entry")
	}
	if res.Changes != 1 {
		t.Errorf("changes %d (%v), want exactly the user update", res.Changes, res.Changed)
	}
}

func TestBreakGlassIssue(t *testing.T) {
	e := newEnv()
	e.run(t)
	m := e.realm("master")
	bg, _ := userByName(m, sso.BreakGlassUser)
	first := m.passwords[bg.ID]
	var handover bytes.Buffer
	if err := sso.IssueBreakGlass(context.Background(), e.cfg, e.kc, e.store, &handover); err != nil {
		t.Fatal(err)
	}
	issued := m.passwords[bg.ID]
	if issued == first || len(issued) != 64 {
		t.Errorf("issue did not set a fresh 64-character password")
	}
	if e.store.entries[sso.BreakGlassPath].Data["password"] != issued {
		t.Error("the issued password is not in the secret store")
	}
	if strings.Count(handover.String(), issued) != 1 {
		t.Error("the issued password is not handed over exactly once")
	}
	if strings.Contains(e.log.String(), issued) {
		t.Error("the issued password is in the log")
	}
	if c := e.kc.connections[len(e.kc.connections)-1]; c != "client:"+sso.HandshakeClient {
		t.Errorf("issue connected as %s, want handshake's client", c)
	}
}

func TestBreakGlassRotation(t *testing.T) {
	e := newEnv()
	e.run(t)
	m := e.realm("master")
	bg, _ := userByName(m, sso.BreakGlassUser)
	var handover bytes.Buffer
	if err := sso.IssueBreakGlass(context.Background(), e.cfg, e.kc, e.store, &handover); err != nil {
		t.Fatal(err)
	}
	issued := m.passwords[bg.ID]
	// A login with the issued value, then the rotation.
	m.lastLogin[bg.ID] = now.Add(time.Minute)
	e.cfg.Now = func() time.Time { return now.Add(2 * time.Minute) }
	res, err := sso.RotateBreakGlass(context.Background(), e.cfg, e.kc, e.store)
	if err != nil {
		t.Fatal(err)
	}
	rotated := m.passwords[bg.ID]
	if rotated == issued || len(rotated) != 64 || res.Changes != 1 {
		t.Errorf("rotation after a login: changed %v, changes %d", rotated != issued, res.Changes)
	}
	if _, err := e.kc.AsUser(context.Background(), sso.BreakGlassUser, issued); err == nil {
		t.Error("the previously issued value is still accepted")
	}
	st := e.store.entries[sso.BreakGlassPath]
	if st.Data["password"] != rotated || st.Metadata["rotatedAt"] != now.Add(2*time.Minute).Format(time.RFC3339) {
		t.Errorf("secret store not updated with the rotated password and rotatedAt (%v)", st.Metadata)
	}
	// No login since the last rotation: nothing to do.
	res, err = sso.RotateBreakGlass(context.Background(), e.cfg, e.kc, e.store)
	if err != nil || res.Changes != 0 || m.passwords[bg.ID] != rotated {
		t.Errorf("rotation without a login: changes %d, err %v", res.Changes, err)
	}
	if strings.Contains(e.log.String(), rotated) || strings.Contains(e.log.String(), issued) {
		t.Error("a break-glass password is in the log")
	}
}

func TestSecondRunChangesNothing(t *testing.T) {
	e := newEnv()
	if res := e.run(t); res.Changes == 0 {
		t.Fatal("first run reported no change")
	}
	writes := len(e.store.writes)
	if res := e.run(t); res.Changes != 0 {
		t.Errorf("second run changes %d (%v), want 0", res.Changes, res.Changed)
	}
	if len(e.store.writes) != writes {
		t.Errorf("second run wrote %v", e.store.writes[writes:])
	}
}

func reversed[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	c := slices.Clone(s)
	slices.Reverse(c)
	return c
}

func reorderRealm(r sso.Realm) sso.Realm {
	r.Roles, r.Scopes = reversed(r.Roles), reversed(r.Scopes)
	r.ClientPolicies = reversed(r.ClientPolicies)
	return r
}

func reorderClient(c sso.Client) sso.Client {
	c.RedirectURIs, c.DefaultScopes = reversed(c.RedirectURIs), reversed(c.DefaultScopes)
	c.ServiceAccountRealmRoles = reversed(c.ServiceAccountRealmRoles)
	if len(c.ServiceAccountClientRoles) == 0 {
		c.ServiceAccountClientRoles = nil
	}
	return c
}

func reorderGroup(g sso.Group) sso.Group {
	g.RealmRoles = reversed(g.RealmRoles)
	if len(g.ClientRoles) == 0 {
		g.ClientRoles = map[string][]string{}
	}
	return g
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

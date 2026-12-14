// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"context"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// fakeTarget is the Kubernetes Secrets the sso job may write.
type fakeTarget struct {
	secrets map[string]map[string]string
	writes  int
}

func (f *fakeTarget) PutSecret(_ context.Context, namespace, name string, data map[string]string) error {
	f.secrets[namespace+"/"+name] = data
	f.writes++
	return nil
}

func (f *fakeTarget) Secret(_ context.Context, namespace, name string) (map[string]string, error) {
	return f.secrets[namespace+"/"+name], nil
}

func (f *fakeTarget) DeleteSecret(_ context.Context, namespace, name string) error {
	delete(f.secrets, namespace+"/"+name)
	return nil
}

func newConformanceEnv() *env {
	e := newEnv()
	e.cfg.Conformance = true
	e.cfg.Secrets = &fakeTarget{secrets: map[string]map[string]string{}}
	return e
}

func target(e *env) *fakeTarget { return e.cfg.Secrets.(*fakeTarget) }

const runnerSecret = "officina-conformance/officina-conformance-keycloak"

// permissionsOf returns the fine-grained admin permissions whose subject is
// the service account of a client, as "type/resource: scope,scope".
func permissionsOf(r *fakeRealm, clientID string) []string {
	var out []string
	for _, p := range r.permissions {
		if p.ServiceAccountOf != clientID {
			continue
		}
		res := slices.Clone(p.Resources)
		slices.Sort(res)
		sc := slices.Clone(p.Scopes)
		slices.Sort(sc)
		out = append(out, p.ResourceType+"/"+strings.Join(res, "+")+": "+strings.Join(sc, ","))
	}
	slices.Sort(out)
	return out
}

// On a test lab the conformance runner gets a confidential client with a
// service account and the password grant (with which smoke.sso signs in as
// the smoke users), whose secret is in the secret store with rotatedAt.
func TestConformanceClient(t *testing.T) {
	e := newConformanceEnv()
	e.run(t)
	r := e.realm(sso.RealmName)
	c, ok := r.clients[sso.ConformanceClient]
	if !ok {
		t.Fatalf("client %s missing on a test lab", sso.ConformanceClient)
	}
	if c.Public || !c.ServiceAccount || c.StandardFlow || c.DeviceGrant || !c.DirectAccessGrants || c.PKCE || len(c.RedirectURIs) != 0 {
		t.Errorf("client %s %+v, want confidential with only the service account and the password grant", sso.ConformanceClient, c)
	}
	for id, other := range r.clients {
		if id != sso.ConformanceClient && other.DirectAccessGrants {
			t.Errorf("client %s has the password grant", id)
		}
	}
	if len(c.ServiceAccountRealmRoles) != 0 || len(c.ServiceAccountClientRoles) != 0 {
		t.Errorf("service account of %s holds roles: realm %v, client %v", sso.ConformanceClient, c.ServiceAccountRealmRoles, c.ServiceAccountClientRoles)
	}
	s := e.store.entries[sso.ConformanceClientPath]
	if s.Data["clientSecret"] == "" || s.Data["clientSecret"] != r.secrets[sso.ConformanceClient] {
		t.Errorf("%s does not hold the client secret", sso.ConformanceClientPath)
	}
	if s.Data["clientId"] != sso.ConformanceClient {
		t.Errorf("%s clientId %q", sso.ConformanceClientPath, s.Data["clientId"])
	}
	if _, err := time.Parse(time.RFC3339, s.Metadata["rotatedAt"]); err != nil {
		t.Errorf("%s rotatedAt %q", sso.ConformanceClientPath, s.Metadata["rotatedAt"])
	}
	if _, ok := e.realm("master").clients[sso.ConformanceClient]; ok {
		t.Errorf("client %s in realm master", sso.ConformanceClient)
	}
	// The runner reads the credentials from the conformance namespace.
	got := target(e).secrets[runnerSecret]
	if got["clientId"] != sso.ConformanceClient || got["clientSecret"] != r.secrets[sso.ConformanceClient] || len(got) != 2 {
		t.Errorf("Secret %s does not hold exactly the client credentials", runnerSecret)
	}
	e.requireNoSecretInLog(t)
}

// The Secret is written only when it differs from the client's credentials.
func TestConformanceSecretWrittenOnlyWhenItDiffers(t *testing.T) {
	e := newConformanceEnv()
	e.run(t)
	writes := target(e).writes
	e.run(t)
	if target(e).writes != writes {
		t.Error("an unchanged Secret was written again")
	}
	target(e).secrets[runnerSecret]["clientSecret"] = "stale"
	if res := e.run(t); res.Changes != 1 {
		t.Errorf("repairing the Secret: changes %d (%v), want 1", res.Changes, res.Changed)
	}
	if target(e).secrets[runnerSecret]["clientSecret"] != e.realm(sso.RealmName).secrets[sso.ConformanceClient] {
		t.Error("a differing Secret was not repaired")
	}
}

// The client manages only the members of the group smoke. It holds nothing
// on the platform groups, which hold real administrators: it can neither add
// a user to one nor remove one from it (the smoke users are in their groups
// from their creation by this job), and it holds nothing on users in general.
func TestConformanceClientManagesOnlyTheSmokeGroup(t *testing.T) {
	e := newConformanceEnv()
	e.run(t)
	r := e.realm(sso.RealmName)
	if !r.realm.AdminPermissionsEnabled {
		t.Fatal("fine-grained admin permissions are not enabled on realm officina")
	}
	g, ok := r.groups[sso.SmokeGroup]
	if !ok {
		t.Fatalf("group /%s missing", sso.SmokeGroup)
	}
	if len(g.RealmRoles) != 0 || len(g.ClientRoles) != 0 {
		t.Errorf("group /%s holds roles: realm %v, client %v", sso.SmokeGroup, g.RealmRoles, g.ClientRoles)
	}
	firstAdmin := ""
	for id, u := range r.users {
		if u.Attributes[sso.FirstAdminAttribute] == "true" {
			firstAdmin = id
		}
	}
	if firstAdmin == "" {
		t.Fatal("no first administrator")
	}
	// Besides the groups: view on the first administrator only (by ID) and
	// on the clients, for the idempotency and re-run scenarios.
	want := []string{"Groups/smoke: manage-members,manage-membership,view-members", "Clients/: view", "Users/" + firstAdmin + ": view"}
	slices.Sort(want)
	if got := permissionsOf(r, sso.ConformanceClient); !slices.Equal(got, want) {
		t.Errorf("permissions of %s:\n got %v\nwant %v", sso.ConformanceClient, got, want)
	}
	for _, p := range r.permissions {
		if p.ResourceType == "Users" && (len(p.Resources) != 1 || !slices.Equal(p.Scopes, []string{"view"})) {
			t.Errorf("permission %s on users %v scopes %v, want view on the first administrator only", p.Name, p.Resources, p.Scopes)
		}
		if strings.Contains(strings.Join(p.Scopes, ","), "manage") && p.ResourceType != "Groups" {
			t.Errorf("permission %s manages %s", p.Name, p.ResourceType)
		}
	}
}

func TestNoConformanceClientOnOtherLabs(t *testing.T) {
	e := newEnv()
	e.run(t)
	r := e.realm(sso.RealmName)
	if _, ok := r.clients[sso.ConformanceClient]; ok {
		t.Errorf("client %s on a lab without conformance", sso.ConformanceClient)
	}
	if _, ok := r.groups[sso.SmokeGroup]; ok {
		t.Errorf("group /%s on a lab without conformance", sso.SmokeGroup)
	}
	if len(r.permissions) != 0 {
		t.Errorf("fine-grained admin permissions on a lab without conformance: %v", permissionsOf(r, sso.ConformanceClient))
	}
	if _, ok := e.store.entries[sso.ConformanceClientPath]; ok {
		t.Errorf("%s written on a lab without conformance", sso.ConformanceClientPath)
	}
}

// A run without conformance deletes a client, group and permissions left by
// an earlier configuration.
func TestConformanceLeftoversRemoved(t *testing.T) {
	e := newConformanceEnv()
	e.run(t)
	e.cfg.Conformance = false
	res := e.run(t)
	r := e.realm(sso.RealmName)
	if _, ok := r.clients[sso.ConformanceClient]; ok {
		t.Error("client officina-conformance left")
	}
	if _, ok := r.groups[sso.SmokeGroup]; ok {
		t.Error("group smoke left")
	}
	if got := permissionsOf(r, sso.ConformanceClient); len(got) != 0 {
		t.Errorf("permissions left: %v", got)
	}
	if _, ok := target(e).secrets[runnerSecret]; ok {
		t.Errorf("Secret %s left", runnerSecret)
	}
	if _, ok := target(e).secrets[smokeUsersSecret]; ok {
		t.Errorf("Secret %s left", smokeUsersSecret)
	}
	for _, u := range r.users {
		if strings.HasPrefix(u.Username, "smoke-") {
			t.Errorf("smoke user %s left", u.Username)
		}
	}
	if res.Changes == 0 {
		t.Error("removing the leftovers reported no change")
	}
}

func TestConformanceSecondRunChangesNothing(t *testing.T) {
	e := newConformanceEnv()
	e.run(t)
	writes := len(e.store.writes)
	if res := e.run(t); res.Changes != 0 {
		t.Errorf("second run changes %d (%v), want 0", res.Changes, res.Changed)
	}
	if len(e.store.writes) != writes {
		t.Errorf("second run wrote %v", e.store.writes[writes:])
	}
}

const smokeUsersSecret = "officina-conformance/officina-conformance-smoke-users"

// smokeUserGroups are the stable smoke users of a test lab with their groups:
// one per platform role, in its group, and one without a role.
func smokeUserGroups() map[string][]string {
	want := map[string][]string{"smoke-norole": {sso.SmokeGroup}}
	for _, role := range platformRoles {
		want["smoke-"+role] = []string{sso.SmokeGroup, role}
	}
	return want
}

// On a test lab the sso job creates the stable smoke users once, enabled and
// already in their groups, with generated permanent passwords that it keeps
// in the secret store (with rotatedAt) and in the one Secret the runner
// reads; it never logs them.
func TestStableSmokeUsers(t *testing.T) {
	e := newConformanceEnv()
	e.run(t)
	r := e.realm(sso.RealmName)
	stored := e.store.entries[sso.SmokeUsersPath]
	if _, err := time.Parse(time.RFC3339, stored.Metadata["rotatedAt"]); err != nil {
		t.Errorf("%s rotatedAt %q", sso.SmokeUsersPath, stored.Metadata["rotatedAt"])
	}
	want := smokeUserGroups()
	for name, groups := range want {
		u, ok := userByName(r, name)
		if !ok {
			t.Errorf("smoke user %s missing", name)
			continue
		}
		got := slices.Clone(u.Groups)
		slices.Sort(got)
		w := slices.Clone(groups)
		slices.Sort(w)
		if !u.Enabled || !slices.Equal(got, w) {
			t.Errorf("smoke user %s enabled %t groups %v, want enabled in %v", name, u.Enabled, got, w)
		}
		pw := r.passwords[u.ID]
		if len(pw) < 32 || r.temporary[u.ID] {
			t.Errorf("smoke user %s: password of %d characters, temporary %t", name, len(pw), r.temporary[u.ID])
		}
		if stored.Data[name] != pw {
			t.Errorf("%s does not hold the password of %s", sso.SmokeUsersPath, name)
		}
	}
	if len(stored.Data) != len(want) {
		t.Errorf("%s holds %d entries, want %d", sso.SmokeUsersPath, len(stored.Data), len(want))
	}
	if got := target(e).secrets[smokeUsersSecret]; !maps.Equal(got, stored.Data) {
		t.Errorf("Secret %s does not hold exactly the smoke users' passwords", smokeUsersSecret)
	}
	e.requireNoSecretInLog(t)

	// Created once: a second run changes no password.
	if res := e.run(t); res.Changes != 0 {
		t.Errorf("second run changes %d (%v), want 0", res.Changes, res.Changed)
	}
	// A lost Secret is written again with the same passwords.
	delete(target(e).secrets, smokeUsersSecret)
	if res := e.run(t); res.Changes != 1 || !maps.Equal(target(e).secrets[smokeUsersSecret], stored.Data) {
		t.Errorf("repairing the Secret: %d changes (%v)", res.Changes, res.Changed)
	}
	// A password the store does not hold is set anew, and both copies follow.
	u, _ := userByName(r, "smoke-officina-viewer")
	data := maps.Clone(stored.Data)
	delete(data, "smoke-officina-viewer")
	e.store.entries[sso.SmokeUsersPath] = storage.Secret{Data: data, Metadata: stored.Metadata}
	e.run(t)
	pw := r.passwords[u.ID]
	if pw == "" || pw == stored.Data["smoke-officina-viewer"] || e.store.entries[sso.SmokeUsersPath].Data["smoke-officina-viewer"] != pw ||
		target(e).secrets[smokeUsersSecret]["smoke-officina-viewer"] != pw {
		t.Error("a password missing from the store was not set anew in the user, the store and the Secret")
	}
	if r.passwords[mustUser(t, r, "smoke-officina-admin").ID] != stored.Data["smoke-officina-admin"] {
		t.Error("another smoke user's password changed")
	}
	e.requireNoSecretInLog(t)
}

// The identity provider refuses the sign-in of a user whose profile lacks a
// required attribute ("account is not fully set up"): its default user
// profile requires an email address, a first and a last name. Every smoke
// user has them, with a verified address and no required action, and a smoke
// user created without them is completed on the next run, its password kept.
func TestSmokeUsersHaveACompleteProfile(t *testing.T) {
	e := newConformanceEnv()
	e.run(t)
	r := e.realm(sso.RealmName)
	for name := range smokeUserGroups() {
		u := mustUser(t, r, name)
		first, last, _ := strings.Cut(u.DisplayName, " ")
		if !strings.HasSuffix(u.Email, "@smoke."+zone) || first == "" || last == "" || len(u.RequiredActions) != 0 {
			t.Errorf("smoke user %s: email %q, display name %q, required actions %v", name, u.Email, u.DisplayName, u.RequiredActions)
		}
	}
	// A smoke user of an earlier version, without a profile.
	u := mustUser(t, r, "smoke-officina-viewer")
	pw := r.passwords[u.ID]
	u.Email, u.DisplayName = "", ""
	r.users[u.ID] = u
	if res := e.run(t); res.Changes != 1 {
		t.Errorf("completing one profile: %d changes (%v), want 1", res.Changes, res.Changed)
	}
	if got := mustUser(t, r, "smoke-officina-viewer"); got.Email == "" || got.DisplayName == "" || r.passwords[u.ID] != pw {
		t.Errorf("profile not completed (%q, %q) or password changed", got.Email, got.DisplayName)
	}
}

// The secret inventory lists the smoke users' passwords as a test-lab entry
// with its one consumer, so that the secret age check accounts for it.
func TestSmokeUsersInTheInventory(t *testing.T) {
	data, err := os.ReadFile("../../../charts/platform/handshake/managed-secrets.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var inv struct {
		Secrets []struct {
			Path, Rotation, Reason string
			ConformanceOnly        bool `json:"conformanceOnly"`
			Consumers              []struct{ Namespace, Kind, Name string }
		}
	}
	if err := yaml.Unmarshal(data, &inv); err != nil {
		t.Fatal(err)
	}
	for _, s := range inv.Secrets {
		if s.Path != sso.SmokeUsersPath {
			continue
		}
		if !s.ConformanceOnly || len(s.Consumers) != 1 || s.Consumers[0].Kind != "Secret" ||
			s.Consumers[0].Namespace+"/"+s.Consumers[0].Name != smokeUsersSecret {
			t.Errorf("inventory entry %+v", s)
		}
		return
	}
	t.Errorf("%s is not in the secret inventory", sso.SmokeUsersPath)
}

func mustUser(t *testing.T, r *fakeRealm, name string) sso.User {
	t.Helper()
	u, ok := userByName(r, name)
	if !ok {
		t.Fatalf("user %s missing", name)
	}
	return u
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package rotation_test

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

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rotation"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

const inventoryFixture = "../../../conformance/testdata/exceptions/managed-secrets/valid.yaml"

var now = time.Date(2026, 11, 1, 3, 30, 0, 0, time.UTC)

func inventory(t *testing.T) []rotation.Entry {
	t.Helper()
	inv, err := rotation.LoadInventory(inventoryFixture)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func names(es []rotation.Entry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Name)
	}
	slices.Sort(out)
	return out
}

func ages(inv []rotation.Entry, age time.Duration) map[string]time.Time {
	m := map[string]time.Time{}
	for _, e := range inv {
		m[e.Name] = now.Add(-age)
	}
	return m
}

var rotatable = []string{
	"argocd-server-key", "harbor-internal", "keycloak-db", "keycloak-handshake-client",
	"rgw-admin", "rgw-audit-collector", "sso-argo-workflows", "sso-harbor", "sso-openbao",
}

func TestSelect(t *testing.T) {
	inv := inventory(t)
	day := 24 * time.Hour
	for _, c := range []struct {
		scope string
		age   time.Duration
		want  []string
	}{
		{rotation.ScopeDue, 27 * day, nil},
		{rotation.ScopeDue, 28 * day, rotatable},
		{rotation.ScopeOverdue, 30 * day, nil},
		{rotation.ScopeOverdue, 30*day + time.Hour, rotatable},
		{rotation.ScopeAll, time.Hour, rotatable},
	} {
		got, err := rotation.Select(inv, c.scope, 30, ages(inv, c.age), now)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(names(got), c.want) {
			t.Errorf("scope %s, age %s: %v, want %v", c.scope, c.age, names(got), c.want)
		}
	}
	// A missing rotatedAt counts as overdue; after-use and none never count.
	got, _ := rotation.Select(inv, rotation.ScopeOverdue, 30, map[string]time.Time{}, now)
	if !slices.Equal(names(got), rotatable) {
		t.Errorf("without rotatedAt: %v", names(got))
	}
	if _, err := rotation.Select(inv, "sometimes", 30, nil, now); err == nil {
		t.Error("an unknown scope was accepted")
	}
}

// fakes of the APIs the rotation reaches, recording one ordered event list.

type world struct {
	events  []string
	store   map[string]storage.Secret
	clients map[string]string // realm/client -> current secret
	grace   map[string]time.Time
	keys    map[string][]storage.AccessKey
	db      map[string]string // login role -> password; no entry = no password
	// nologin are the login roles disabled with NOLOGIN.
	nologin map[string]bool
	// secrets are the Kubernetes Secrets the rotation wrote (namespace/name).
	secrets map[string]map[string]string
	fail    map[string]error
	seq     int
}

func (w *world) PutSecret(_ context.Context, ns, name string, data map[string]string) error {
	w.ev("secret:%s/%s", ns, name)
	if w.secrets == nil {
		w.secrets = map[string]map[string]string{}
	}
	w.secrets[ns+"/"+name] = maps.Clone(data)
	return nil
}

func (w *world) ev(format string, args ...any) {
	w.events = append(w.events, fmt.Sprintf(format, args...))
}

func (w *world) next(prefix string) string {
	w.seq++
	return fmt.Sprintf("%s-%03d-%s", prefix, w.seq, strings.Repeat("v", 24))
}

func (w *world) Read(_ context.Context, path string) (*storage.Secret, error) {
	s, ok := w.store[path]
	if !ok {
		return nil, nil
	}
	return &s, nil
}

func (w *world) Write(_ context.Context, path string, s storage.Secret) error {
	if err := w.fail["write:"+path]; err != nil {
		return err
	}
	w.ev("store:%s", path)
	w.store[path] = s
	return nil
}

func (w *world) RotateClientSecret(_ context.Context, realm, clientID string) (string, time.Time, error) {
	if err := w.fail["keycloak:"+clientID]; err != nil {
		return "", time.Time{}, err
	}
	w.ev("keycloak:%s/%s", realm, clientID)
	w.clients[realm+"/"+clientID] = w.next("client")
	w.grace[realm+"/"+clientID] = now.Add(24 * time.Hour)
	return w.clients[realm+"/"+clientID], now.Add(24 * time.Hour), nil
}

func (w *world) SetHarborClientSecret(_ context.Context, s string) error {
	w.ev("tool:harbor")
	if s != w.clients["officina/harbor"] {
		return errors.New("harbor got another secret")
	}
	return nil
}

// SetOpenBaoClientSecret records a call that the rotation must not make.
func (w *world) SetOpenBaoClientSecret(context.Context, string) error {
	w.ev("tool:openbao")
	return nil
}

func (w *world) ListKeys(_ context.Context, uid string) ([]string, error) {
	var out []string
	for _, k := range w.keys[uid] {
		out = append(out, k.AccessKeyID)
	}
	return out, nil
}

func (w *world) CreateKey(_ context.Context, uid string) (storage.AccessKey, error) {
	w.ev("rgw:create:%s", uid)
	k := storage.AccessKey{AccessKeyID: w.next("AKID"), SecretKey: w.next("rgwsecret")}
	w.keys[uid] = append(w.keys[uid], k)
	return k, nil
}

func (w *world) RemoveKey(_ context.Context, uid, id string) error {
	w.ev("rgw:remove:%s", uid)
	w.keys[uid] = slices.DeleteFunc(w.keys[uid], func(k storage.AccessKey) bool { return k.AccessKeyID == id })
	return nil
}

func (w *world) SetRolePassword(_ context.Context, role, password string) error {
	w.ev("db:set:%s", role)
	w.db[role] = password
	w.nologin[role] = false
	return nil
}

func (w *world) DisableRole(_ context.Context, role string) error {
	w.ev("db:disable:%s", role)
	delete(w.db, role)
	w.nologin[role] = true
	return nil
}

func (w *world) WaitDelivered(_ context.Context, e rotation.Entry, key, value string) error {
	if err := w.fail["deliver:"+e.Name]; err != nil {
		return err
	}
	if w.store[e.Path].Data[key] != value {
		return fmt.Errorf("not delivered")
	}
	w.ev("delivered:%s", e.Name)
	return nil
}

func (w *world) RolloutRestart(_ context.Context, c rotation.Consumer) error {
	w.ev("restart:%s/%s/%s", c.Namespace, c.Kind, c.Name)
	return nil
}

func (w *world) WaitRollout(_ context.Context, c rotation.Consumer) error {
	w.ev("rolled:%s/%s/%s", c.Namespace, c.Kind, c.Name)
	return nil
}

func meta(t time.Time) map[string]string {
	return map[string]string{"rotatedAt": t.Format(time.RFC3339)}
}

// newWorld returns a lab whose every entry was rotated at the given time.
func newWorld(at time.Time) *world {
	w := &world{
		store: map[string]storage.Secret{}, clients: map[string]string{}, grace: map[string]time.Time{},
		keys: map[string][]storage.AccessKey{}, db: map[string]string{}, nologin: map[string]bool{}, fail: map[string]error{},
	}
	for _, c := range []string{"argo-workflows", "harbor", "openbao"} {
		w.clients["officina/"+c] = "old-client-secret-" + c
		w.store["kv/officina/sso/"+c] = storage.Secret{Data: map[string]string{"clientSecret": w.clients["officina/"+c]}, Metadata: meta(at)}
	}
	w.clients["master/officina-handshake"] = "old-handshake-client-secret"
	w.store["kv/officina/keycloak/handshake-client"] = storage.Secret{Data: map[string]string{"clientSecret": "old-handshake-client-secret"}, Metadata: meta(at)}
	for uid, path := range map[string]string{"officina-audit-collector": "kv/officina/rgw/audit-collector", "officina-rgw-admin": "kv/officina/rgw/admin"} {
		k := storage.AccessKey{AccessKeyID: "AKIDOLD" + uid, SecretKey: "old-rgw-secret-" + uid}
		w.keys[uid] = []storage.AccessKey{k}
		w.store[path] = storage.Secret{Data: map[string]string{"accessKeyId": k.AccessKeyID, "secretAccessKey": k.SecretKey}, Metadata: meta(at)}
	}
	w.db["keycloak_a"], w.db["keycloak_b"] = "old-db-password-a", "old-db-password-b"
	w.store["kv/officina/keycloak/db"] = storage.Secret{Data: map[string]string{"keycloak_a": "old-db-password-a", "keycloak_b": "old-db-password-b", "activeRole": "keycloak_a"}, Metadata: meta(at)}
	w.store["kv/officina/harbor/internal"] = storage.Secret{Data: map[string]string{"coreSecret": "old-core-secret", "databasePassword": "old-harbor-db"}, Metadata: meta(at)}
	w.store["kv/officina/argocd/server-key"] = storage.Secret{Data: map[string]string{"server.secretkey": "old-argocd-key"}, Metadata: meta(at)}
	return w
}

func (w *world) deps(log *bytes.Buffer) rotation.Deps {
	return rotation.Deps{
		Store: w, Keycloak: w, Tools: w, RGW: w, Database: w, Cluster: w,
		Now: func() time.Time { return now }, Log: log,
	}
}

func runRotation(t *testing.T, w *world, inv []rotation.Entry, scope string) (rotation.Result, *bytes.Buffer) {
	t.Helper()
	log := &bytes.Buffer{}
	res, err := rotation.Run(context.Background(), rotation.Config{Scope: scope, MaxAgeDays: 30, Inventory: inv}, w.deps(log))
	if err != nil {
		t.Fatalf("rotate-secrets: %v", err)
	}
	return res, log
}

func before(t *testing.T, events []string, a, b string) {
	t.Helper()
	ia, ib := slices.Index(events, a), slices.Index(events, b)
	if ia < 0 || ib < 0 || ia > ib {
		t.Errorf("want %q before %q in %v", a, b, events)
	}
}

func TestKeycloakGrace(t *testing.T) {
	w := newWorld(now.AddDate(0, 0, -29))
	res, _ := runRotation(t, w, inventory(t), rotation.ScopeDue)
	for _, c := range []struct{ realm, client, path string }{
		{"officina", "argo-workflows", "kv/officina/sso/argo-workflows"},
		{"officina", "harbor", "kv/officina/sso/harbor"},
		{"officina", "openbao", "kv/officina/sso/openbao"},
		{"master", "officina-handshake", "kv/officina/keycloak/handshake-client"},
	} {
		s := w.store[c.path]
		if s.Data["clientSecret"] != w.clients[c.realm+"/"+c.client] || s.Metadata["rotatedAt"] != now.Format(time.RFC3339) {
			t.Errorf("%s: new secret and rotatedAt not written", c.path)
		}
		if !w.grace[c.realm+"/"+c.client].Equal(now.Add(24 * time.Hour)) {
			t.Errorf("%s/%s: the previous secret does not stay valid for 24 h", c.realm, c.client)
		}
		before(t, w.events, "keycloak:"+c.realm+"/"+c.client, "store:"+c.path)
	}
	before(t, w.events, "store:kv/officina/sso/harbor", "tool:harbor")
	// The handshake's role may not change the secret store's sign-on: the
	// new client secret is only written to its entry.
	if slices.Contains(w.events, "tool:openbao") {
		t.Errorf("the rotation changed the secret store's sign-on: %v", w.events)
	}
	before(t, w.events, "delivered:sso-argo-workflows", "restart:argo-workflows/Deployment/argo-workflows-server")
	for _, n := range []string{"sso-argo-workflows", "sso-harbor", "sso-openbao", "keycloak-handshake-client"} {
		if !slices.Contains(res.Rotated, n) {
			t.Errorf("summary lacks %s: %v", n, res.Rotated)
		}
	}
}

func TestDualKeyRGW(t *testing.T) {
	w := newWorld(now.AddDate(0, 0, -29))
	runRotation(t, w, inventory(t), rotation.ScopeDue)
	for uid, path := range map[string]string{"officina-audit-collector": "kv/officina/rgw/audit-collector", "officina-rgw-admin": "kv/officina/rgw/admin"} {
		keys := w.keys[uid]
		if len(keys) != 1 || keys[0].AccessKeyID == "AKIDOLD"+uid {
			t.Errorf("%s keys %v, want exactly one new key", uid, keys)
			continue
		}
		if w.store[path].Data["accessKeyId"] != keys[0].AccessKeyID || w.store[path].Data["secretAccessKey"] != keys[0].SecretKey {
			t.Errorf("%s: the new key is not in the secret store", path)
		}
		before(t, w.events, "rgw:create:"+uid, "store:"+path)
		name := map[string]string{"officina-audit-collector": "rgw-audit-collector", "officina-rgw-admin": "rgw-admin"}[uid]
		before(t, w.events, "store:"+path, "delivered:"+name)
		before(t, w.events, "delivered:"+name, "rgw:remove:"+uid)
	}
}

func TestDualKeyKeycloakDatabase(t *testing.T) {
	w := newWorld(now.AddDate(0, 0, -29))
	runRotation(t, w, inventory(t), rotation.ScopeDue)
	s := w.store["kv/officina/keycloak/db"]
	if s.Data["activeRole"] != "keycloak_b" || s.Data["keycloak_b"] == "old-db-password-b" || w.db["keycloak_b"] != s.Data["keycloak_b"] {
		t.Errorf("the inactive role was not renewed and made active: %v", s.Data["activeRole"])
	}
	// The previous role is disabled: NOLOGIN with its password removed,
	// never an empty password, and its password leaves the store too.
	if _, has := w.db["keycloak_a"]; has {
		t.Error("the previous role still has a password (an empty password is not a disabled role)")
	}
	if !w.nologin["keycloak_a"] || w.nologin["keycloak_b"] {
		t.Errorf("NOLOGIN roles %v, want only keycloak_a", w.nologin)
	}
	if v, has := s.Data["keycloak_a"]; has {
		t.Errorf("the store entry still holds a property for the previous role (%d characters)", len(v))
	}
	before(t, w.events, "db:set:keycloak_b", "store:kv/officina/keycloak/db")
	before(t, w.events, "store:kv/officina/keycloak/db", "restart:keycloak/Keycloak/keycloak")
	before(t, w.events, "rolled:keycloak/Keycloak/keycloak", "db:disable:keycloak_a")

	// The next rotation renews the disabled role, which logs in again, and
	// disables the other one.
	runRotation(t, w, inventory(t), rotation.ScopeAll)
	s = w.store["kv/officina/keycloak/db"]
	if s.Data["activeRole"] != "keycloak_a" || s.Data["keycloak_a"] == "" || w.db["keycloak_a"] != s.Data["keycloak_a"] || w.nologin["keycloak_a"] {
		t.Errorf("the second rotation did not renew and enable keycloak_a (active %v)", s.Data["activeRole"])
	}
	if _, has := w.db["keycloak_b"]; has || !w.nologin["keycloak_b"] {
		t.Error("the second rotation did not disable keycloak_b")
	}
	if _, has := s.Data["keycloak_b"]; has {
		t.Error("the store entry still holds a property for keycloak_b")
	}
}

func TestRegenerateAndRoll(t *testing.T) {
	w := newWorld(now.AddDate(0, 0, -29))
	runRotation(t, w, inventory(t), rotation.ScopeDue)
	if w.store["kv/officina/harbor/internal"].Data["coreSecret"] == "old-core-secret" || w.store["kv/officina/argocd/server-key"].Data["server.secretkey"] == "old-argocd-key" {
		t.Error("regenerate-and-roll entries kept their values")
	}
	before(t, w.events, "store:kv/officina/argocd/server-key", "delivered:argocd-server-key")
	before(t, w.events, "delivered:argocd-server-key", "restart:argocd/Deployment/argocd-server")
	// The Harbor components restart one at a time.
	var harbor []string
	for _, e := range w.events {
		if strings.HasPrefix(e, "restart:harbor/") || strings.HasPrefix(e, "rolled:harbor/") {
			harbor = append(harbor, e)
		}
	}
	if len(harbor) != 10 {
		t.Fatalf("Harbor restarts %v, want five restarts each followed by its rollout", harbor)
	}
	for i := 0; i < len(harbor); i += 2 {
		if !strings.HasPrefix(harbor[i], "restart:") || harbor[i+1] != "rolled:"+strings.TrimPrefix(harbor[i], "restart:") {
			t.Errorf("Harbor restarts not one at a time: %v", harbor)
		}
	}
}

func TestFailureKeepsTheOldValue(t *testing.T) {
	w := newWorld(now.AddDate(0, 0, -29))
	w.fail["deliver:rgw-audit-collector"] = errors.New("ExternalSecret not synced within 1h")
	log := &bytes.Buffer{}
	_, err := rotation.Run(context.Background(), rotation.Config{Scope: rotation.ScopeDue, MaxAgeDays: 30, Inventory: inventory(t)}, w.deps(log))
	if err == nil || !strings.Contains(err.Error(), "rgw-audit-collector") {
		t.Fatalf("error %v, want one naming rgw-audit-collector", err)
	}
	if !slices.ContainsFunc(w.keys["officina-audit-collector"], func(k storage.AccessKey) bool { return k.AccessKeyID == "AKIDOLDofficina-audit-collector" }) {
		t.Error("the old key was removed although the consumer never got the new one")
	}
	w2 := newWorld(now.AddDate(0, 0, -29))
	w2.fail["keycloak:harbor"] = errors.New("503")
	_, err = rotation.Run(context.Background(), rotation.Config{Scope: rotation.ScopeDue, MaxAgeDays: 30, Inventory: inventory(t)}, w2.deps(log))
	if err == nil || !strings.Contains(err.Error(), "sso-harbor") {
		t.Fatalf("error %v, want one naming sso-harbor", err)
	}
	if w2.store["kv/officina/sso/harbor"].Data["clientSecret"] != "old-client-secret-harbor" {
		t.Error("a failed client rotation changed the stored secret")
	}
}

func TestNothingDue(t *testing.T) {
	w := newWorld(now.AddDate(0, 0, -1))
	res, _ := runRotation(t, w, inventory(t), rotation.ScopeDue)
	if res.Changes != 0 || len(res.Rotated) != 0 || len(w.events) != 0 {
		t.Errorf("nothing due: changes %d, rotated %v, events %v", res.Changes, res.Rotated, w.events)
	}
}

func TestNoSecretValueInOutput(t *testing.T) {
	w := newWorld(now.AddDate(0, 0, -29))
	w.fail["deliver:argocd-server-key"] = errors.New("timeout")
	log := &bytes.Buffer{}
	res, err := rotation.Run(context.Background(), rotation.Config{Scope: rotation.ScopeAll, MaxAgeDays: 30, Inventory: inventory(t)}, w.deps(log))
	text := log.String() + fmt.Sprint(res)
	if err != nil {
		text += err.Error()
	}
	for _, s := range w.store {
		for k, v := range s.Data {
			if k != "activeRole" && len(v) >= 8 && strings.Contains(text, v) {
				t.Errorf("output contains the value of %s", k)
			}
		}
	}
	for _, ks := range w.keys {
		for _, k := range ks {
			if strings.Contains(text, k.SecretKey) {
				t.Error("output contains an RGW secret key")
			}
		}
	}
}

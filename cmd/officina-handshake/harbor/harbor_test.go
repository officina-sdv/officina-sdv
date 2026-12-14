// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harbor_test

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

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

const zone = "lab1.example.org"

var now = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// fakeHarbor is an in-memory registry API behind the local admin login.
type fakeHarbor struct {
	adminPassword string
	oidc          harbor.OIDCConfig
	projects      []string
	members       map[string]map[string]string // project -> group -> role
	robots        map[int64]harbor.Robot
	robotSecrets  map[int64]string
	oidcUsers     []string
	logins        []string
	seq           int64
	calls         []string
	// hideSecret makes OIDCConfig leave the client secret out, as the
	// registry's API does.
	hideSecret bool
	// auditEndpoint and skipAuditDB are the audit log forwarding settings.
	auditEndpoint string
	skipAuditDB   bool
	// adminLogins are the admin logins of the audit log's database copy.
	adminLogins []time.Time
}

func (h *fakeHarbor) AuditForwarding(context.Context) (string, bool, error) {
	return h.auditEndpoint, !h.skipAuditDB, nil
}

func (h *fakeHarbor) AdminLogins(context.Context) ([]time.Time, error) { return h.adminLogins, nil }

func (h *fakeHarbor) SetAuditForwarding(_ context.Context, endpoint string) error {
	h.calls = append(h.calls, "SetAuditForwarding")
	h.auditEndpoint, h.skipAuditDB = endpoint, false
	return nil
}

func newHarbor(adminPassword string) *fakeHarbor {
	return &fakeHarbor{
		adminPassword: adminPassword,
		projects:      []string{"officina-mirror", "officina-integration"},
		members:       map[string]map[string]string{"officina-mirror": {}, "officina-integration": {}},
		robots:        map[int64]harbor.Robot{}, robotSecrets: map[int64]string{},
	}
}

func (h *fakeHarbor) Login(_ context.Context, username, password string) (harbor.API, error) {
	if username != "admin" || password != h.adminPassword {
		return nil, errors.New("401: wrong user name or password")
	}
	h.logins = append(h.logins, password)
	return h, nil
}

func (h *fakeHarbor) OIDCConfig(context.Context) (*harbor.OIDCConfig, error) {
	c := h.oidc
	if h.hideSecret {
		c.ClientSecret = ""
	}
	return &c, nil
}

func (h *fakeHarbor) SetOIDCConfig(_ context.Context, c harbor.OIDCConfig) error {
	h.calls = append(h.calls, "SetOIDCConfig")
	h.oidc = c
	return nil
}

func (h *fakeHarbor) Projects(context.Context) ([]string, error) {
	return slices.Clone(h.projects), nil
}

func (h *fakeHarbor) Members(_ context.Context, project string) ([]harbor.Member, error) {
	var out []harbor.Member
	for g, r := range h.members[project] {
		out = append(out, harbor.Member{Group: g, Role: r})
	}
	return out, nil
}

func (h *fakeHarbor) SetMember(_ context.Context, project string, m harbor.Member) error {
	h.calls = append(h.calls, "SetMember")
	h.members[project][m.Group] = m.Role
	return nil
}

func (h *fakeHarbor) RemoveMember(_ context.Context, project, group string) error {
	h.calls = append(h.calls, "RemoveMember")
	delete(h.members[project], group)
	return nil
}

func (h *fakeHarbor) Robots(context.Context) ([]harbor.Robot, error) {
	return slices.Collect(maps.Values(h.robots)), nil
}

func (h *fakeHarbor) CreateRobot(_ context.Context, r harbor.Robot, durationDays int) (harbor.Robot, string, error) {
	h.calls = append(h.calls, "CreateRobot")
	h.seq++
	r.ID, r.Level, r.ExpiresAt = h.seq, "system", now.AddDate(0, 0, durationDays)
	h.robots[r.ID] = r
	h.robotSecrets[r.ID] = fmt.Sprintf("robot-secret-%d-%s", h.seq, strings.Repeat("r", 16))
	return r, h.robotSecrets[r.ID], nil
}

func (h *fakeHarbor) RefreshRobot(_ context.Context, id int64, durationDays int) (harbor.Robot, string, error) {
	h.calls = append(h.calls, "RefreshRobot")
	r, ok := h.robots[id]
	if !ok {
		return harbor.Robot{}, "", errors.New("404 robot not found")
	}
	h.seq++
	r.ExpiresAt = now.AddDate(0, 0, durationDays)
	h.robots[id] = r
	h.robotSecrets[id] = fmt.Sprintf("robot-secret-%d-%s", h.seq, strings.Repeat("s", 16))
	return r, h.robotSecrets[id], nil
}

func (h *fakeHarbor) DeleteRobot(_ context.Context, id int64) error {
	h.calls = append(h.calls, "DeleteRobot")
	delete(h.robots, id)
	delete(h.robotSecrets, id)
	return nil
}

func (h *fakeHarbor) SetAdminPassword(_ context.Context, password string) error {
	h.calls = append(h.calls, "SetAdminPassword")
	h.adminPassword = password
	return nil
}

func (h *fakeHarbor) OIDCUsers(context.Context) ([]string, error) { return h.oidcUsers, nil }

type fakeStore struct {
	entries map[string]storage.Secret
	// writes records new secret versions, metaWrites metadata-only writes.
	writes     []string
	metaWrites []string
}

// refused is the secret store's answer to custom metadata beyond its limits
// (64 keys, keys of 128 bytes, values of 512 bytes); nil within them.
func refused(path string, md map[string]string) error {
	bad := len(md) > 64
	for k, v := range md {
		bad = bad || len(k) > 128 || len(v) > 512
	}
	if bad {
		return fmt.Errorf("secret store POST %s: 400 Bad Request", strings.Replace(path, "kv/", "kv/metadata/", 1))
	}
	return nil
}

func (s *fakeStore) WriteMetadata(_ context.Context, path string, md map[string]string) error {
	e, ok := s.entries[path]
	if !ok {
		return fmt.Errorf("no entry at %s", path)
	}
	if err := refused(path, md); err != nil {
		return err
	}
	e.Metadata = md
	s.entries[path] = e
	s.metaWrites = append(s.metaWrites, path)
	return nil
}

func (s *fakeStore) Read(_ context.Context, path string) (*storage.Secret, error) {
	e, ok := s.entries[path]
	if !ok {
		return nil, nil
	}
	return &e, nil
}

// Write stores a new version and then its metadata, as the secret store
// does: refused metadata leaves the new value with the earlier metadata.
func (s *fakeStore) Write(_ context.Context, path string, e storage.Secret) error {
	s.writes = append(s.writes, path)
	if err := refused(path, e.Metadata); err != nil {
		s.entries[path] = storage.Secret{Data: e.Data, Metadata: s.entries[path].Metadata}
		return err
	}
	s.entries[path] = e
	return nil
}

func (s *fakeStore) Delete(_ context.Context, path string) error {
	delete(s.entries, path)
	return nil
}

const firstAdmin = "deployer-generated-admin-password-0123456789abcdef0123456789abcd"

type env struct {
	h     *fakeHarbor
	store *fakeStore
	cfg   harbor.Config
	log   *bytes.Buffer
	clock time.Time
}

func newEnv() *env {
	e := &env{h: newHarbor(firstAdmin), log: &bytes.Buffer{}, clock: now}
	e.store = &fakeStore{entries: map[string]storage.Secret{
		harbor.AdminPath:         {Data: map[string]string{"password": firstAdmin}, Metadata: map[string]string{"rotatedAt": now.Add(-time.Hour).Format(time.RFC3339)}},
		"kv/officina/sso/harbor": {Data: map[string]string{"clientSecret": "harbor-client-secret-value"}, Metadata: map[string]string{"rotatedAt": now.Format(time.RFC3339)}},
	}}
	e.cfg = harbor.Config{
		Zone: zone,
		Identities: []harbor.Identity{
			{Name: "officina-ci", Namespace: "officina-workflows", Projects: []harbor.ProjectAccess{{Project: "officina-mirror", Access: "pull"}}},
		},
		Now: func() time.Time { return e.clock },
		Log: e.log,
	}
	return e
}

func (e *env) run(t *testing.T) harbor.Result {
	t.Helper()
	res, err := harbor.Run(context.Background(), e.cfg, e.h, e.store)
	if err != nil {
		t.Fatalf("harbor run: %v", err)
	}
	return res
}

func (e *env) robot(t *testing.T, name string) harbor.Robot {
	t.Helper()
	for _, r := range e.h.robots {
		if r.Name == "robot$officina-ci-"+name {
			return r
		}
	}
	t.Fatalf("no robot for %s: %v", name, e.h.robots)
	return harbor.Robot{}
}

func TestOIDCSettings(t *testing.T) {
	e := newEnv()
	e.run(t)
	c := e.h.oidc
	if c.Endpoint != "https://keycloak."+zone+"/realms/officina" || c.ClientID != "harbor" || c.ClientSecret != "harbor-client-secret-value" {
		t.Errorf("OIDC endpoint %q client %q, secret from kv/officina/sso/harbor %v", c.Endpoint, c.ClientID, c.ClientSecret == "harbor-client-secret-value")
	}
	if c.GroupFilter != "^officina-" || c.AdminGroup != "officina-admin" || c.GroupsClaim != "groups" || !c.VerifyCert {
		t.Errorf("OIDC groups: filter %q admin %q claim %q verify %v", c.GroupFilter, c.AdminGroup, c.GroupsClaim, c.VerifyCert)
	}
	if strings.Contains(e.log.String(), "harbor-client-secret-value") {
		t.Error("the client secret is in the log")
	}
}

// Project membership follows the permission table.
func TestProjectMembership(t *testing.T) {
	e := newEnv()
	e.run(t)
	want := map[string]map[string]string{
		"officina-mirror": {
			"officina-tenant-admin": "guest", "officina-developer": "guest", "officina-sim-engineer": "guest",
			"officina-viewer": "limitedGuest", "officina-auditor": "limitedGuest",
		},
		"officina-integration": {
			"officina-tenant-admin": "guest", "officina-integrator": "developer",
			"officina-viewer": "limitedGuest", "officina-auditor": "limitedGuest",
		},
	}
	for p, w := range want {
		if !maps.Equal(e.h.members[p], w) {
			t.Errorf("members of %s %v, want %v", p, e.h.members[p], w)
		}
	}
	// A member outside the table is removed.
	e.h.members["officina-mirror"]["officina-ci"] = "developer"
	e.run(t)
	if _, ok := e.h.members["officina-mirror"]["officina-ci"]; ok {
		t.Error("a member outside the table was kept")
	}
}

// The local admin password is rotated at the end of every run that used it.
func TestAdminPasswordRotatedAfterUse(t *testing.T) {
	e := newEnv()
	e.run(t)
	st := e.store.entries[harbor.AdminPath]
	pw := st.Data["password"]
	if pw == firstAdmin || len(pw) != 64 || e.h.adminPassword != pw {
		t.Errorf("admin password not rotated to a fresh 64-character value held in %s", harbor.AdminPath)
	}
	if st.Metadata["rotatedAt"] != now.Format(time.RFC3339) {
		t.Errorf("rotatedAt %q", st.Metadata["rotatedAt"])
	}
	if e.h.calls[len(e.h.calls)-1] != "SetAdminPassword" {
		t.Errorf("the rotation is not the last call: %v", e.h.calls)
	}
	if _, err := e.h.Login(context.Background(), "admin", firstAdmin); err == nil {
		t.Error("the previous admin password is still accepted")
	}
	for _, s := range []string{firstAdmin, pw} {
		if strings.Contains(e.log.String(), s) {
			t.Error("an admin password is in the log")
		}
	}
}

func TestAdminRotationAndIssue(t *testing.T) {
	e := newEnv()
	e.run(t)
	before := e.store.entries[harbor.AdminPath].Data["password"]
	var handover bytes.Buffer
	if err := harbor.IssueAdmin(context.Background(), e.cfg, e.h, e.store, &handover); err != nil {
		t.Fatal(err)
	}
	issued := e.store.entries[harbor.AdminPath].Data["password"]
	if issued == before || len(issued) != 64 || e.h.adminPassword != issued || strings.Count(handover.String(), issued) != 1 {
		t.Error("issue did not set a fresh password and hand it over exactly once")
	}
	if _, err := harbor.RotateAdmin(context.Background(), e.cfg, e.h, e.store); err != nil {
		t.Fatal(err)
	}
	if e.h.adminPassword == issued || e.store.entries[harbor.AdminPath].Data["password"] != e.h.adminPassword {
		t.Error("rotate-harbor-admin did not replace the issued password")
	}
	if strings.Contains(e.log.String(), issued) {
		t.Error("the issued password is in the log")
	}
}

// One system robot per CI identity, with exactly its project permissions.
func TestRobotAccounts(t *testing.T) {
	e := newEnv()
	e.run(t)
	r := e.robot(t, "officina-ci")
	if r.Level != "system" || !r.ExpiresAt.Equal(now.AddDate(0, 0, 7)) {
		t.Errorf("robot level %q expiry %v, want system and 7 days", r.Level, r.ExpiresAt)
	}
	if len(r.Permissions) != 1 || r.Permissions[0].Project != "officina-mirror" || !slices.Equal(r.Permissions[0].Access, []string{"pull"}) {
		t.Errorf("robot permissions %+v, want pull on officina-mirror only", r.Permissions)
	}
	st := e.store.entries[harbor.RobotPathPrefix+"officina-ci"]
	if st.Data["username"] != r.Name || st.Data["password"] != e.h.robotSecrets[r.ID] || st.Metadata["rotatedAt"] == "" {
		t.Errorf("robot secret not written to %sofficina-ci", harbor.RobotPathPrefix)
	}
	for _, w := range e.store.writes {
		if strings.HasPrefix(w, "kv/officina/harbor/robots/") && w != harbor.RobotPathPrefix+"officina-ci" {
			t.Errorf("robot secret written to %s", w)
		}
	}
	if users, _ := e.h.OIDCUsers(context.Background()); len(users) != 0 {
		t.Errorf("OIDC users created for CI identities: %v", users)
	}
	if strings.Contains(e.log.String(), e.h.robotSecrets[r.ID]) {
		t.Error("the robot secret is in the log")
	}
}

func TestRobotRotation(t *testing.T) {
	e := newEnv()
	e.run(t)
	first := e.robot(t, "officina-ci")
	secret := e.h.robotSecrets[first.ID]

	// Four days later nothing is due.
	e.clock = now.AddDate(0, 0, 4)
	res, err := harbor.RotateRobots(context.Background(), e.cfg, e.h, e.store)
	if err != nil || res.Changes != 0 || e.h.robotSecrets[first.ID] != secret {
		t.Fatalf("rotate-robots with 3 days left: changes %d, err %v", res.Changes, err)
	}
	// With less than three days left the robot is rotated.
	e.clock = now.AddDate(0, 0, 5)
	res, err = harbor.RotateRobots(context.Background(), e.cfg, e.h, e.store)
	if err != nil || res.Changes != 1 || e.h.robotSecrets[first.ID] == secret {
		t.Fatalf("rotate-robots with 2 days left: changes %d, err %v", res.Changes, err)
	}
	if e.store.entries[harbor.RobotPathPrefix+"officina-ci"].Data["password"] != e.h.robotSecrets[first.ID] {
		t.Error("the rotated robot secret is not in the secret store")
	}
	// A missing or differing copy in the secret store is rotated at once.
	for name, broken := range map[string]func(){
		"missing": func() { delete(e.store.entries, harbor.RobotPathPrefix+"officina-ci") },
		"differing": func() {
			e.store.entries[harbor.RobotPathPrefix+"officina-ci"] = storage.Secret{Data: map[string]string{"username": "robot$other"}}
		},
	} {
		broken()
		before := e.h.robotSecrets[first.ID]
		res, err = harbor.RotateRobots(context.Background(), e.cfg, e.h, e.store)
		if err != nil || res.Changes != 1 || e.h.robotSecrets[first.ID] == before {
			t.Errorf("%s copy: changes %d, err %v", name, res.Changes, err)
		}
	}
	// rotate-robots used the admin password, so, like every handshake run
	// that uses it, it ends by rotating it.
	if e.h.calls[len(e.h.calls)-1] != "SetAdminPassword" || e.store.entries[harbor.AdminPath].Data["password"] != e.h.adminPassword {
		t.Errorf("rotate-robots did not end with the admin rotation: %v", e.h.calls)
	}
}

func TestRemovedIdentityDeletesItsRobot(t *testing.T) {
	e := newEnv()
	e.run(t)
	e.cfg.Identities = nil
	e.run(t)
	if len(e.h.robots) != 0 {
		t.Errorf("robots left: %v", e.h.robots)
	}
}

func TestSecondRunChangesNothingButTheAdminRotation(t *testing.T) {
	e := newEnv()
	e.run(t)
	calls := len(e.h.calls)
	res := e.run(t)
	// Only the closing admin rotation runs again; it is not a change of the
	// registry's configuration.
	if res.Changes != 0 {
		t.Errorf("second run changes %d (%v), want 0", res.Changes, res.Changed)
	}
	if got := e.h.calls[calls:]; !slices.Equal(got, []string{"SetAdminPassword"}) {
		t.Errorf("second run calls %v, want only the admin rotation", got)
	}
}

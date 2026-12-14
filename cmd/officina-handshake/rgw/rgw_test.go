// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package rgw_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/fakes"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rgw"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

const access = "AKIDRGWADMIN"

type memStore struct{ m map[string]storage.Secret }

func (s *memStore) Read(_ context.Context, p string) (*storage.Secret, error) {
	v, ok := s.m[p]
	if !ok {
		return nil, nil
	}
	return &v, nil
}

func (s *memStore) Write(_ context.Context, p string, v storage.Secret) error {
	s.m[p] = v
	return nil
}

func newClient(t *testing.T) (*rgw.Client, *fakes.RGW) {
	t.Helper()
	f := fakes.NewRGW(access)
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &rgw.Client{Endpoint: srv.URL, AccessKey: access, SecretKey: "admin-secret", HTTP: srv.Client(),
		Now: func() time.Time { return time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC) }}, f
}

func storageConfig(conformance bool) storage.Config {
	return storage.Config{IssuerURL: "https://kubernetes.default.svc.cluster.local", IssuerThumbprints: []string{"aa11"},
		RetentionDays: 1095, MaxAgeDays: 30, ConformanceEnabled: conformance}
}

// The storage job against the RGW APIs: everything is created on the first
// run, and the second run reads back exactly what it wrote and changes nothing.
func TestStorageJobThroughTheRGWAPIs(t *testing.T) {
	c, f := newClient(t)
	store := &memStore{m: map[string]storage.Secret{}}
	ctx := context.Background()
	res, err := storage.Run(ctx, storageConfig(true), c, store)
	if err != nil {
		t.Fatal(err)
	}
	if res.Changes == 0 || f.Unsigned != 0 {
		t.Fatalf("first run: %d changes, %d unsigned requests", res.Changes, f.Unsigned)
	}
	ev := f.Buckets["officina-evidence"]
	if ev == nil || !ev.ObjectLock || !ev.Versioning || ev.Mode != "COMPLIANCE" || ev.Days != 1095 {
		t.Errorf("evidence bucket %+v", ev)
	}
	if art := f.Buckets[storage.ArtifactsBucket]; art == nil || art.ObjectLock || !art.Versioning {
		t.Errorf("artefact bucket %+v", art)
	}
	if len(f.Providers) != 1 {
		t.Errorf("providers %v", f.Providers)
	}
	for _, p := range f.Providers {
		if p[1][0] != storage.Audience || p[2][0] != "aa11" {
			t.Errorf("provider %v", p)
		}
	}
	if len(f.Roles) != 5 {
		t.Errorf("roles %v", f.Roles)
	}
	for name, r := range f.Roles {
		if r["session"] != "3600" {
			t.Errorf("role %s: maximum session %s s, want 3600", name, r["session"])
		}
	}
	u := f.Users["officina-audit-collector"]
	if u == nil || len(u.Keys) != 1 || !strings.Contains(u.Policy, "s3:PutObject") {
		t.Fatalf("collector %+v", u)
	}
	if store.m["kv/officina/rgw/audit-collector"].Data["accessKeyId"] != u.Keys[0][0] {
		t.Error("the collector key is not in the secret store")
	}

	f.Mutations = nil
	res, err = storage.Run(ctx, storageConfig(true), c, store)
	if err != nil || res.Changes != 0 || len(f.Mutations) != 0 {
		t.Errorf("second run: %d changes, mutations %v, %v", res.Changes, f.Mutations, err)
	}

	// A role that differs is updated in place.
	f.Roles["export-reader"]["session"] = "60"
	f.Mutations = nil
	if res, err := storage.Run(ctx, storageConfig(true), c, store); err != nil || res.Changes != 1 {
		t.Errorf("drifted role: %d changes %v", res.Changes, err)
	}
	if f.Roles["export-reader"]["session"] != "3600" || len(f.Mutations) != 3 {
		t.Errorf("update of the drifted role: %v", f.Mutations)
	}
}

// The gateway refuses a role whose maximum session is under one hour or over
// twelve, on creation and on update, and keeps what it had.
func TestRoleMaximumSessionOutsideTheGatewayRangeIsRefused(t *testing.T) {
	c, f := newClient(t)
	ctx := context.Background()
	for _, secs := range []int{0, 900, 3599, 43201} {
		err := c.CreateRole(ctx, storage.Role{Name: "short", MaxSessionDuration: secs})
		var api *rgw.APIError
		if !errors.As(err, &api) || api.Status != http.StatusBadRequest || api.Code != "InvalidInput" {
			t.Errorf("create with %d s: %v, want 400 InvalidInput", secs, err)
		}
	}
	if len(f.Roles) != 0 {
		t.Fatalf("a refused role was stored: %v", f.Roles)
	}
	for _, secs := range []int{3600, 43200} {
		if err := c.CreateRole(ctx, storage.Role{Name: "ok", MaxSessionDuration: secs}); err != nil {
			t.Errorf("create with %d s: %v", secs, err)
		}
	}
	if err := c.UpdateRole(ctx, storage.Role{Name: "ok", MaxSessionDuration: 900}); err == nil || f.Roles["ok"]["session"] != "43200" {
		t.Errorf("update to 900 s: %v, stored %s", err, f.Roles["ok"]["session"])
	}
}

// A run whose write of the collector's policy the gateway refused leaves the
// user without a policy. The run fails, and so does every run while the
// gateway refuses; the first run the gateway accepts writes the policy and
// only then issues the key. A policy changed at the gateway is written
// again as well.
func TestUserPolicyIsConvergedThroughTheRGWAPIs(t *testing.T) {
	const collector = "officina-audit-collector"
	c, f := newClient(t)
	store := &memStore{m: map[string]storage.Secret{}}
	ctx := context.Background()

	f.FailOn = "PutUserPolicy"
	for i := range 2 {
		if _, err := storage.Run(ctx, storageConfig(false), c, store); err == nil || !strings.Contains(err.Error(), "PutUserPolicy") {
			t.Fatalf("run %d with the policy write refused: %v", i+1, err)
		}
		if u := f.Users[collector]; u == nil || u.Policy != "" || len(u.Keys) != 0 || len(store.m) != 0 {
			t.Fatalf("run %d: collector %+v, secret store %v; want the user alone, without policy or key", i+1, u, store.m)
		}
	}

	f.FailOn = ""
	if _, err := storage.Run(ctx, storageConfig(false), c, store); err != nil {
		t.Fatal(err)
	}
	u := f.Users[collector]
	if !strings.Contains(u.Policy, "s3:PutObject") || len(u.Keys) != 1 {
		t.Fatalf("collector after the repair: %+v", u)
	}
	want := u.Policy

	f.Mutations = nil
	if res, err := storage.Run(ctx, storageConfig(false), c, store); err != nil || res.Changes != 0 || len(f.Mutations) != 0 {
		t.Errorf("run after the repair: %d changes, mutations %v, %v", res.Changes, f.Mutations, err)
	}

	u.Policy = strings.Replace(want, "s3:PutObject", "s3:*", 1)
	f.Mutations = nil
	res, err := storage.Run(ctx, storageConfig(false), c, store)
	if err != nil || res.Changes != 1 || len(f.Mutations) != 1 || f.Mutations[0] != "PutUserPolicy" {
		t.Errorf("drifted policy: %d changes, mutations %v, %v", res.Changes, f.Mutations, err)
	}
	if u.Policy != want || len(u.Keys) != 1 {
		t.Errorf("collector after the drift: %+v", u)
	}
}

func TestBucketWithoutObjectLockIsRefused(t *testing.T) {
	c, f := newClient(t)
	f.Buckets["officina-evidence"] = &fakes.RGWBucket{Versioning: true}
	_, err := storage.Run(context.Background(), storageConfig(false), c, &memStore{m: map[string]storage.Secret{}})
	if err == nil || !strings.Contains(err.Error(), "without object lock") {
		t.Errorf("an evidence bucket without object lock: %v", err)
	}
}

func TestRGWErrorsNameTheOperation(t *testing.T) {
	ctx := context.Background()
	for _, op := range []string{"ListOpenIDConnectProviders", "GetRole", "CreateRole", "PutRolePolicy", "PutUserPolicy", "CreateKey"} {
		c, f := newClient(t)
		f.FailOn = op
		_, err := storage.Run(ctx, storageConfig(false), c, &memStore{m: map[string]storage.Secret{}})
		var api *rgw.APIError
		if !errors.As(err, &api) || api.Status != http.StatusInternalServerError {
			t.Errorf("%s: %v", op, err)
		}
	}
	c, f := newClient(t)
	f.FailOn = "s3:versioning=PUT"
	if _, err := storage.Run(ctx, storageConfig(false), c, &memStore{m: map[string]storage.Secret{}}); err == nil {
		t.Error("a failed versioning call passed")
	}
	bad := &rgw.Client{Endpoint: c.Endpoint, AccessKey: "AKIDOTHER", SecretKey: "x", HTTP: c.HTTP}
	_, err := bad.GetBucket(ctx, "officina-evidence")
	var denied *rgw.APIError
	if !errors.As(err, &denied) || denied.Status != http.StatusForbidden {
		t.Errorf("another key: %v", err)
	}
	if _, err := bad.GetRole(ctx, "x"); err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Errorf("another key names RGW's error code: %v", err)
	}
	unreachable := &rgw.Client{Endpoint: "http://127.0.0.1:1"}
	if _, err := unreachable.GetRole(ctx, "x"); err == nil {
		t.Error("an unreachable endpoint answered")
	}
	if e := (&rgw.APIError{Op: "GetRole", Status: 502}).Error(); !strings.Contains(e, "Bad Gateway") {
		t.Errorf("error text %q", e)
	}
}

func TestUserKeysAndPolicy(t *testing.T) {
	c, _ := newClient(t)
	ctx := context.Background()
	if u, err := c.GetUser(ctx, "nobody"); u != nil || err != nil {
		t.Errorf("missing user: %v %v", u, err)
	}
	if _, err := c.ListKeys(ctx, "nobody"); err == nil {
		t.Error("keys of a missing user")
	}
	pol := storage.PolicyDocument{Version: "2012-10-17", Statement: []storage.Statement{{Effect: "Allow", Action: []string{"s3:PutObject"}, Resource: []string{"arn:aws:s3:::officina-audit/*"}}}}
	if err := c.CreateUser(ctx, storage.User{UID: "u1", DisplayName: "User one", Policy: pol}); err != nil {
		t.Fatal(err)
	}
	u, err := c.GetUser(ctx, "u1")
	if err != nil || u.DisplayName != "User one" || len(u.Policy.Statement) != 1 {
		t.Fatalf("user %+v %v", u, err)
	}
	k1, err := c.CreateKey(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := c.CreateKey(ctx, "u1")
	if err != nil || k2.AccessKeyID == k1.AccessKeyID {
		t.Fatalf("second key %v %v", k2, err)
	}
	if err := c.RemoveKey(ctx, "u1", k1.AccessKeyID); err != nil {
		t.Fatal(err)
	}
	ids, err := c.ListKeys(ctx, "u1")
	if err != nil || len(ids) != 1 || ids[0] != k2.AccessKeyID {
		t.Errorf("keys %v %v", ids, err)
	}
	if err := c.RemoveKey(ctx, "nobody", "x"); err == nil {
		t.Error("removed a key of a missing user")
	}
	if err := c.UpdateRole(ctx, storage.Role{Name: "absent"}); err == nil {
		t.Error("updated a missing role")
	}
}

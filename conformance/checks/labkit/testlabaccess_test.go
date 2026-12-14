// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// accessLab adds the reads and writes of the scenarios to the fake identity
// provider and secret store of the credentials tests.
type accessLab struct {
	*credsLab
	custom map[string]map[string]any // kv metadata path -> custom_metadata
	posts  []string
}

func newAccessLab(t *testing.T) *accessLab {
	t.Helper()
	l := &accessLab{credsLab: newCredsLab(t, keycloakSecret(), conformanceAccount()),
		custom: map[string]map[string]any{"officina/rgw/audit-collector": {"rotatedAt": "2026-10-30T10:00:00Z", "fingerprint": "f1"}}}
	kc := l.kc.handler(t)
	kcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization") == "Bearer "+kcToken
		switch {
		case auth && r.Method == http.MethodGet && r.URL.Path == "/admin/realms/officina/users" && r.URL.Query().Get("q") == "officina-first-admin:true":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "u-1", "username": "admin@example.org", "email": "admin@example.org", "requiredActions": []string{"UPDATE_PASSWORD"}}})
		case auth && r.Method == http.MethodGet && r.URL.Path == "/admin/realms/officina/clients":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"clientId": "argocd"}, {"clientId": "harbor"}, {"clientId": "officina-conformance"}})
		default:
			kc.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(kcSrv.Close)
	bao := l.bao.handler(t)
	baoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, isMeta := strings.CutPrefix(r.URL.Path, "/v1/kv/metadata/")
		if isMeta && r.Header.Get("X-Vault-Token") == baoToken {
			if cm, ok := l.custom[rest]; ok {
				switch r.Method {
				case http.MethodGet:
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"custom_metadata": cm}})
					return
				case http.MethodPost:
					var body map[string]any
					_ = json.NewDecoder(r.Body).Decode(&body)
					l.custom[rest], _ = body["custom_metadata"].(map[string]any)
					l.posts = append(l.posts, rest)
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}
		bao.ServeHTTP(w, r)
	}))
	t.Cleanup(baoSrv.Close)
	l.env.Keycloak.URL, l.env.OpenBao.URL = kcSrv.URL, baoSrv.URL
	return l
}

// The runner reads the first administrator with its own client.
func TestFirstAdminWithTheConformanceClient(t *testing.T) {
	l := newAccessLab(t)
	a, err := labkit.NewSmokeAdmin(context.Background(), l.env, l.k)
	if err != nil {
		t.Fatal(err)
	}
	u, err := a.FirstAdmin(context.Background())
	if err != nil || u.ID != "u-1" || u.Email != "admin@example.org" || len(u.RequiredActions) != 1 {
		t.Errorf("first administrator %+v, err %v", u, err)
	}
	n, err := a.ClientCount(context.Background())
	if err != nil || n != 3 {
		t.Errorf("clients %d, err %v", n, err)
	}
}

// The runner ages an S3 store key's rotatedAt with the metadata-only role,
// keeping the other custom metadata, and nothing outside the S3 store keys.
func TestSetRotatedAtOfAnS3Key(t *testing.T) {
	l := newAccessLab(t)
	m, err := labkit.NewSecretMetadata(context.Background(), l.env, l.k)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	if err := m.SetRotatedAt(context.Background(), "kv/officina/rgw/audit-collector", at); err != nil {
		t.Fatal(err)
	}
	cm := l.custom["officina/rgw/audit-collector"]
	if cm["rotatedAt"] != "2026-09-01T00:00:00Z" || cm["fingerprint"] != "f1" {
		t.Errorf("custom metadata %v", cm)
	}
	if err := m.SetRotatedAt(context.Background(), "kv/officina/sso/harbor", at); err == nil {
		t.Error("the metadata of another secret was changed")
	}
	if len(l.posts) != 1 {
		t.Errorf("writes %v", l.posts)
	}
}

// The S3 store's administration API lists a user's access key IDs, never
// a secret key.
func TestAccessKeysOfAUser(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/user" || r.URL.Query().Get("uid") != "officina-audit-collector" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"user": "officina-audit-collector", "access_key": "AK2", "secret_key": "SECRET"}, {"access_key": "AK1", "secret_key": "SECRET"}}})
	}))
	t.Cleanup(srv.Close)
	a := &labkit.Admin{S3: &labkit.S3{Endpoint: srv.URL, Creds: labkit.Credentials{AccessKeyID: "a", SecretAccessKey: "b"}, HTTP: srv.Client()}}
	keys, err := a.AccessKeys(context.Background(), "officina-audit-collector")
	if err != nil || strings.Join(keys, ",") != "AK1,AK2" {
		t.Errorf("keys %v, err %v", keys, err)
	}
}

// Deployer audit actions are counted from the NDJSON batches.
func TestCountAuditActions(t *testing.T) {
	batches := [][]byte{
		[]byte(`{"action":"deployer.run-start"}` + "\n" + `{"action":"deployer.openbao-reinit"}` + "\n"),
		[]byte(`{"action":"deployer.openbao-reinit"}` + "\n" + "not json\n"),
	}
	if n := labkit.CountActions(batches, "deployer.openbao-reinit"); n != 2 {
		t.Errorf("count %d, want 2", n)
	}
}

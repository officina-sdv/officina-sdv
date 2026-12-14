// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

const inventoryFixture = "../../../conformance/testdata/exceptions/managed-secrets/valid.yaml"

// deployerValues are the values the deployer generated before OpenBao
// existed (Harbor's internal secrets, Argo CD's server key) and the two login
// role passwords of the identity provider's database.
func deployerValues() map[string]map[string]string {
	return map[string]map[string]string{
		"harbor-internal": {
			"coreSecret": "canary-core-0001", "jobserviceSecret": "canary-js-0002", "registrySecret": "canary-reg-0003",
			"registryCredentialsPassword": "canary-regpw-0004", "xsrfKey": "canary-xsrf-00000000000000000005",
			"tokenSigningKey": "canary-tsk-0006", "databasePassword": "canary-db-0007", "valkeyPassword": "canary-vk-0008",
		},
		"harbor-secret-key": {"secretKey": "canary-sk-000009"},
		"argocd-server-key": {"server.secretkey": "canary-argocd-0010"},
		"keycloak-db":       {"keycloak_a": "canary-kca-0011", "keycloak_b": "canary-kcb-0012"},
		"harbor-admin":      {"password": "canary-harbor-admin-0013"},
	}
}

func allValues(v map[string]map[string]string) []string {
	var out []string
	for _, m := range v {
		for _, s := range m {
			out = append(out, s)
		}
	}
	return out
}

func newWriter(t *testing.T, b *fakeBao, now time.Time, log *bytes.Buffer) *openbao.ManagedWriter {
	t.Helper()
	secrets, err := openbao.LoadManagedSecrets(inventoryFixture)
	if err != nil {
		t.Fatal(err)
	}
	b.addToken("bootloader-token")
	c := openbao.NewClient(b.srv.URL, b.srv.Client())
	c.SetToken("bootloader-token")
	return &openbao.ManagedWriter{Client: c, Secrets: secrets, Now: func() time.Time { return now }, Log: log}
}

func TestLoadManagedSecrets(t *testing.T) {
	secrets, err := openbao.LoadManagedSecrets(inventoryFixture)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]openbao.ManagedSecret{}
	for _, s := range secrets {
		byName[s.Name] = s
	}
	for _, name := range openbao.DeployerOwned {
		if byName[name].Path == "" {
			t.Errorf("deployer-owned entry %s has no path in the inventory", name)
		}
	}
	if got := byName["keycloak-db"]; got.Path != "kv/officina/keycloak/db" || got.Rotation != "dual-key" {
		t.Errorf("keycloak-db entry %+v", got)
	}
	if got := byName["openbao-unseal-key"]; got.Path != "" || got.Location == "" || got.Recovery == "" {
		t.Errorf("unseal key entry %+v", got)
	}
	want := []string{"harbor-internal", "harbor-secret-key", "argocd-server-key", "keycloak-db", "harbor-admin"}
	if got := byName["harbor-admin"]; got.Path != "kv/officina/harbor/admin" || got.Rotation != "after-use" {
		t.Errorf("harbor-admin entry %+v", got)
	}
	if _, ok := byName["harbor-break-glass"]; ok {
		t.Error("the inventory still lists harbor-break-glass; Harbor's admin password is harbor-admin")
	}
	if !slices.Equal(openbao.DeployerOwned, want) {
		t.Errorf("deployer-owned entries %v, want %v", openbao.DeployerOwned, want)
	}
}

func TestManagedSecretsWrittenOnce(t *testing.T) {
	b := newFakeBao(t)
	log := &bytes.Buffer{}
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	w := newWriter(t, b, now, log)
	values := deployerValues()

	written, err := w.Sync(context.Background(), values)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(written)
	want := slices.Clone(openbao.DeployerOwned)
	slices.Sort(want)
	if !slices.Equal(written, want) {
		t.Errorf("written %v, want %v", written, want)
	}
	paths := map[string]string{
		"harbor-internal":   "officina/harbor/internal",
		"harbor-secret-key": "officina/harbor/secret-key",
		"argocd-server-key": "officina/argocd/server-key",
		"keycloak-db":       "officina/keycloak/db",
		"harbor-admin":      "officina/harbor/admin",
	}
	for name, p := range paths {
		data := b.kvData(p)
		for k, v := range values[name] {
			if data[k] != v {
				t.Errorf("%s: key %s not stored at kv/%s", name, k, p)
			}
		}
		if got, _ := b.kvCustom(p)["rotatedAt"].(string); got != now.Format(time.RFC3339) {
			t.Errorf("%s: rotatedAt %q, want %q", name, got, now.Format(time.RFC3339))
		}
	}
	if d := b.kvData("officina/keycloak/db"); d["keycloak_a"] == nil || d["keycloak_b"] == nil {
		t.Error("keycloak-db lacks one of the login roles keycloak_a and keycloak_b")
	}
	// Only the deployer's own paths are written.
	for _, r := range b.writes() {
		ok := false
		for _, p := range paths {
			ok = ok || strings.HasSuffix(r.Path, p)
		}
		if !ok {
			t.Errorf("write outside the deployer's entries: %s %s", r.Method, r.Path)
		}
	}

	// A second run, later, finds every value and writes nothing.
	n := len(b.writes())
	w2 := newWriter(t, b, now.Add(48*time.Hour), log)
	written, err = w2.Sync(context.Background(), values)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 0 || len(b.writes()) != n {
		t.Errorf("second run wrote %v (%d requests)", written, len(b.writes())-n)
	}
	for name, p := range paths {
		if got, _ := b.kvCustom(p)["rotatedAt"].(string); got != now.Format(time.RFC3339) {
			t.Errorf("%s: rotatedAt changed to %q", name, got)
		}
	}

	for _, v := range allValues(values) {
		if strings.Contains(log.String(), v) {
			t.Errorf("log shows a generated value")
		}
	}

	// The writer never reads a value back: the deployer's policy forbids
	// reading Harbor's admin password, so presence comes from metadata.
	for _, r := range b.reqs() {
		if r.Method == http.MethodGet && strings.HasPrefix(r.Path, "kv/data/") {
			t.Errorf("the writer read a value: %s", r.Path)
		}
	}
}

func TestManagedSecretsMissingValue(t *testing.T) {
	b := newFakeBao(t)
	log := &bytes.Buffer{}
	w := newWriter(t, b, time.Now(), log)
	values := deployerValues()
	delete(values["keycloak-db"], "keycloak_b")
	delete(values, "argocd-server-key")

	_, err := w.Sync(context.Background(), values)
	if err == nil {
		t.Fatal("missing values accepted")
	}
	if !strings.Contains(err.Error(), "argocd-server-key") {
		t.Errorf("error %q does not name the entry", err)
	}
	for _, v := range allValues(deployerValues()) {
		if strings.Contains(err.Error(), v) || strings.Contains(log.String(), v) {
			t.Error("error or log shows a generated value")
		}
	}
}

func TestManagedSecretsFailurePreservesExistingCredentials(t *testing.T) {
	const path = "officina/keycloak/db"
	for _, tc := range []struct {
		name   string
		method string
		path   string
		status int
	}{
		{"metadata denied", http.MethodGet, "kv/metadata/" + path, http.StatusForbidden},
		{"concurrent create", http.MethodPost, "kv/data/" + path, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeBao(t)
			var log bytes.Buffer
			w := newWriter(t, b, time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC), &log)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := w.Sync(ctx, deployerValues()); err != nil {
				t.Fatal(err)
			}
			b.mu.Lock()
			existing := b.kv[path]
			existing.Versions[0].Data["activeRole"] = "keycloak_b"
			beforeData := maps.Clone(existing.Versions[0].Data)
			beforeMetadata := maps.Clone(existing.Custom)
			if tc.method == http.MethodPost {
				// The entry appears after the absence check, before CAS=0.
				delete(b.kv, path)
			}
			b.mu.Unlock()
			b.onRequest = func(r baoRequest) {
				if r.Method == tc.method && r.Path == tc.path {
					b.mu.Lock()
					defer b.mu.Unlock()
					if tc.method == http.MethodPost {
						b.kv[path] = existing
					} else {
						delete(b.tokens, r.Token)
					}
				}
			}
			start := len(b.reqs())
			log.Reset()
			values := deployerValues()
			values["keycloak-db"] = map[string]string{"keycloak_a": "replacement-a", "keycloak_b": "replacement-b"}
			written, err := w.Sync(ctx, values)
			var apiErr *openbao.APIError
			if !errors.As(err, &apiErr) || apiErr.Status != tc.status || apiErr.Path != tc.path {
				t.Fatalf("expected failure at %s with status %d, got %v", tc.path, tc.status, err)
			}
			if len(written) != 0 || log.Len() != 0 {
				t.Error("failed reconciliation reported successful writes")
			}
			requests := b.reqs()[start:]
			last := requests[len(requests)-1]
			if last.Method != tc.method || last.Path != tc.path {
				t.Error("reconciliation continued after failure")
			}
			for _, r := range requests[:len(requests)-1] {
				if r.Method != http.MethodGet || !strings.HasPrefix(r.Path, "kv/metadata/") {
					t.Errorf("unexpected request before failure: %s %s", r.Method, r.Path)
				}
			}
			b.mu.Lock()
			after := b.kv[path]
			preserved := after != nil && len(after.Versions) == 1 &&
				maps.Equal(after.Versions[0].Data, beforeData) && maps.Equal(after.Custom, beforeMetadata)
			b.mu.Unlock()
			if !preserved {
				t.Error("existing passwords, active role, version or rotation metadata changed")
			}
			for _, value := range allValues(values) {
				if strings.Contains(err.Error()+log.String(), value) {
					t.Error("failure disclosed a generated secret")
				}
			}
		})
	}
}

func TestDeployerPolicyReadsOnlyMetadataOfOthers(t *testing.T) {
	p := openbao.Policies()["officina-bootloader"]
	if p == "" {
		t.Fatal("no officina-bootloader policy")
	}
	// Metadata of every entry, for the age check of the smoke run.
	for _, path := range []string{"kv/metadata/officina/sso/harbor", "kv/metadata/officina/rgw/admin", "kv/metadata/officina/harbor/admin"} {
		if !policyAllows(p, path, "read") {
			t.Errorf("deployer cannot read metadata %s", path)
		}
	}
	if !policyAllows(p, "kv/metadata/officina/sso", "list") && !policyAllows(p, "kv/metadata/officina/", "list") {
		t.Error("deployer cannot list KV metadata")
	}
	// No value outside its own paths.
	for _, path := range []string{
		"kv/data/officina/sso/harbor", "kv/data/officina/sso/argo-workflows", "kv/data/officina/rgw/admin",
		"kv/data/officina/rgw/audit-collector", "kv/data/officina/keycloak/handshake-client",
		"kv/data/officina/harbor/admin", "kv/data/officina/keycloak/break-glass",
	} {
		if policyAllows(p, path, "read") {
			t.Errorf("deployer can read the value %s", path)
		}
	}
	// Its own entries.
	for _, path := range []string{
		"kv/data/officina/harbor/internal", "kv/data/officina/harbor/secret-key",
		"kv/data/officina/argocd/server-key", "kv/data/officina/keycloak/db",
		"kv/data/officina/pki/ca", "kv/data/officina/rgw/sts-key",
	} {
		if !policyAllows(p, path, "create") {
			t.Errorf("deployer cannot create its entry %s", path)
		}
	}
	// Metadata may carry rotatedAt for its own entries.
	if !policyAllows(p, "kv/metadata/officina/harbor/internal", "update") && !policyAllows(p, "kv/metadata/officina/harbor/internal", "create") {
		t.Error("deployer cannot write metadata of its own entries")
	}
	if policyAllows(p, "kv/metadata/officina/sso/harbor", "update") {
		t.Error("deployer can change metadata of another entry")
	}
}

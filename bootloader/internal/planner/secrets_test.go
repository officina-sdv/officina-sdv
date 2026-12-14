// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

var secretsNow = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// metadataReader returns custom_metadata.rotatedAt per KV path, as the
// deployer's metadata-only policy reads it (never a value).
type metadataReader struct {
	rotatedAt map[string]time.Time
	reads     []string
}

func (m *metadataReader) RotatedAt(_ context.Context, path string) (time.Time, bool, error) {
	m.reads = append(m.reads, path)
	t, ok := m.rotatedAt[path]
	return t, ok, nil
}

func inventoryEntries() []openbao.ManagedSecret {
	return []openbao.ManagedSecret{
		{Name: "sso-harbor", Path: "kv/officina/sso/harbor", Rotation: "keycloak-grace"},
		{Name: "rgw-admin", Path: "kv/officina/rgw/admin", Rotation: "dual-key"},
		{Name: "argocd-server-key", Path: "kv/officina/argocd/server-key", Rotation: "regenerate-and-roll"},
		{Name: "harbor-admin", Path: "kv/officina/harbor/admin", Rotation: "after-use"},
		{Name: "rgw-sts-key", Path: "kv/officina/rgw/sts-key", Rotation: "none", Reason: "single key"},
		{Name: "keycloak-realm-keys", Location: "keycloak database", Rotation: "none", Reason: "held by Keycloak"},
	}
}

func TestOverdueSecretsArePlanned(t *testing.T) {
	m := &metadataReader{rotatedAt: map[string]time.Time{
		"kv/officina/sso/harbor":        secretsNow.AddDate(0, 0, -31),
		"kv/officina/rgw/admin":         secretsNow.AddDate(0, 0, -29),
		"kv/officina/argocd/server-key": secretsNow.AddDate(0, 0, -30).Add(-time.Minute),
		"kv/officina/harbor/admin":      secretsNow.AddDate(0, 0, -400),
		"kv/officina/rgw/sts-key":       secretsNow.AddDate(0, 0, -400),
	}}
	changes, err := planner.OverdueSecrets(context.Background(), inventoryEntries(), m, 30, secretsNow)
	if err != nil {
		t.Fatal(err)
	}
	want := []planner.InfraChange{
		{Stage: "stage4", Resource: "secret/argocd-server-key", Action: "update", Reason: "max age exceeded"},
		{Stage: "stage4", Resource: "secret/sso-harbor", Action: "update", Reason: "max age exceeded"},
	}
	if !slices.Equal(changes, want) {
		t.Errorf("changes %+v, want %+v", changes, want)
	}
	for _, p := range m.reads {
		if p == "kv/officina/harbor/admin" || p == "kv/officina/rgw/sts-key" {
			t.Errorf("metadata of %s read although it is not rotated by age", p)
		}
	}
}

func TestSecretsWithinTheirAgePlanNothing(t *testing.T) {
	m := &metadataReader{rotatedAt: map[string]time.Time{
		"kv/officina/sso/harbor":        secretsNow.AddDate(0, 0, -30),
		"kv/officina/rgw/admin":         secretsNow,
		"kv/officina/argocd/server-key": secretsNow.AddDate(0, 0, -2),
	}}
	changes, err := planner.OverdueSecrets(context.Background(), inventoryEntries(), m, 30, secretsNow)
	if err != nil || len(changes) != 0 {
		t.Errorf("changes %+v, err %v; want none", changes, err)
	}
}

// A rotatable entry without metadata has no known age: it is overdue.
func TestSecretWithoutMetadataIsOverdue(t *testing.T) {
	m := &metadataReader{rotatedAt: map[string]time.Time{
		"kv/officina/sso/harbor":        secretsNow,
		"kv/officina/argocd/server-key": secretsNow,
	}}
	changes, err := planner.OverdueSecrets(context.Background(), inventoryEntries(), m, 30, secretsNow)
	if err != nil || len(changes) != 1 || changes[0].Resource != "secret/rgw-admin" {
		t.Errorf("changes %+v, err %v; want rgw-admin", changes, err)
	}
}

type failingReader struct{}

func (failingReader) RotatedAt(context.Context, string) (time.Time, bool, error) {
	return time.Time{}, false, errors.New("403 permission denied")
}

// The shipped inventory: the object store's administration key, which the
// object store operator owns, and the client secret of the Argo Workflows
// server, which is not deployed, are not rotated, each with its reason, so
// plan never lists them for stage 4, even without any recorded age.
func TestShippedInventoryPlansNoUnrotatedSecret(t *testing.T) {
	inv, err := openbao.LoadManagedSecrets("../../../charts/platform/handshake/managed-secrets.yaml")
	if err != nil {
		t.Fatal(err)
	}
	changes, err := planner.OverdueSecrets(context.Background(), inv, &metadataReader{}, 30, secretsNow)
	if err != nil {
		t.Fatal(err)
	}
	planned := map[string]bool{}
	for _, c := range changes {
		planned[c.Resource] = true
	}
	for _, name := range []string{"rgw-admin", "sso-argo-workflows"} {
		if planned["secret/"+name] {
			t.Errorf("plan lists %s for stage 4", name)
		}
		i := slices.IndexFunc(inv, func(e openbao.ManagedSecret) bool { return e.Name == name })
		if i < 0 || inv[i].Rotation != "none" || strings.TrimSpace(inv[i].Reason) == "" {
			t.Errorf("%s is not an entry with rotation none and a reason", name)
		}
	}
	for _, name := range []string{"rgw-audit-collector", "harbor-internal", "sso-harbor"} {
		if !planned["secret/"+name] {
			t.Errorf("plan does not list %s without a recorded age: %+v", name, changes)
		}
	}
}

func TestMetadataErrorIsReported(t *testing.T) {
	if _, err := planner.OverdueSecrets(context.Background(), inventoryEntries(), failingReader{}, 30, secretsNow); err == nil {
		t.Error("a metadata read error was ignored")
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package rotation_test

import (
	"bytes"
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rotation"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// shippedInventory is the inventory the handshake chart ships.
const shippedInventory = "../../../charts/platform/handshake/managed-secrets.yaml"

func shipped(t *testing.T) []rotation.Entry {
	t.Helper()
	inv, err := rotation.LoadInventory(shippedInventory)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// harborInternal is a store entry of Harbor's internal secrets in the
// formats the deployer generates them.
func harborInternal() map[string]string {
	return map[string]string{
		"coreSecret":                  "oldCoreSecret016",
		"jobserviceSecret":            "oldJobservice016",
		"registrySecret":              strings.Repeat("r", 32),
		"xsrfKey":                     strings.Repeat("x", 32),
		"valkeyPassword":              strings.Repeat("v", 32),
		"registryCredentialsPassword": strings.Repeat("c", 32),
		"databasePassword":            strings.Repeat("d", 32),
		"tokenSigningKey":             "-----BEGIN RSA PRIVATE KEY-----\nMIIG5AIBAAKCAYEAold\n-----END RSA PRIVATE KEY-----\n",
	}
}

// testLab is a test lab (conformance on) whose every entry is due.
func testLab() *world {
	w := newWorld(now.AddDate(0, 0, -29))
	w.clients["officina/officina-conformance"] = "old-client-secret-officina-conformance"
	w.store["kv/officina/sso/officina-conformance"] = storage.Secret{
		Data: map[string]string{"clientSecret": "old-client-secret-officina-conformance"}, Metadata: meta(now.AddDate(0, 0, -29)),
	}
	w.store["kv/officina/harbor/internal"] = storage.Secret{Data: harborInternal(), Metadata: meta(now.AddDate(0, 0, -29))}
	return w
}

func runShipped(t *testing.T, w *world, conformance bool) rotation.Result {
	t.Helper()
	res, err := rotation.Run(context.Background(),
		rotation.Config{Scope: rotation.ScopeAll, MaxAgeDays: 30, Inventory: shipped(t), Conformance: conformance},
		w.deps(&bytes.Buffer{}))
	if err != nil {
		t.Fatalf("rotate-secrets: %v", err)
	}
	return res
}

// A run of every secret of the shipped inventory renews each rotatable
// entry and leaves out the object store's administration key (its operator
// owns it and keeps only its first key) and the client secret of the Argo
// Workflows server (not deployed, nothing reads it).
func TestShippedInventoryRotatesEveryRotatableEntry(t *testing.T) {
	w := testLab()
	res := runShipped(t, w, true)
	got := slices.Sorted(slices.Values(res.Rotated))
	want := []string{
		"argocd-server-key", "harbor-internal", "keycloak-db", "keycloak-handshake-client",
		"rgw-audit-collector", "sso-harbor", "sso-officina-conformance", "sso-openbao",
	}
	if !slices.Equal(got, want) {
		t.Errorf("rotated %v, want %v", got, want)
	}
	if keys := w.keys["officina-rgw-admin"]; len(keys) != 1 || keys[0].AccessKeyID != "AKIDOLDofficina-rgw-admin" {
		t.Errorf("the administration user's keys changed: %v", keys)
	}
	if w.clients["officina/argo-workflows"] != "old-client-secret-argo-workflows" {
		t.Error("the Argo Workflows client secret was rotated")
	}
	for _, e := range w.events {
		if strings.Contains(e, "argo-workflows") || strings.Contains(e, "rgw/admin") {
			t.Errorf("event %q of an entry that is not rotated", e)
		}
	}
}

// The conformance runner reads its client secret from its own Secret, which
// no ExternalSecret delivers: the rotation writes it after the store entry.
func TestConformanceRunnerSecretFollowsTheRotation(t *testing.T) {
	w := testLab()
	runShipped(t, w, true)
	const runner = "officina-conformance/officina-conformance-keycloak"
	got := w.secrets[runner]
	secret := w.clients["officina/officina-conformance"]
	if secret == "old-client-secret-officina-conformance" {
		t.Fatal("the conformance runner's client secret was not rotated")
	}
	if got["clientId"] != "officina-conformance" || got["clientSecret"] != secret || len(got) != 2 {
		t.Errorf("the runner's Secret holds %d keys and not the new client ID and secret", len(got))
	}
	before(t, w.events, "store:kv/officina/sso/officina-conformance", "secret:"+runner)

	// On a lab without conformance the entry and its Secret are left alone.
	w2 := testLab()
	runShipped(t, w2, false)
	if _, ok := w2.secrets[runner]; ok {
		t.Error("the runner's Secret was written on a lab without conformance")
	}
}

// Harbor's internal secrets: the rotation renews only the values Harbor's
// components read as they are, each in the length the Harbor chart demands
// (16 characters for the core and job service secrets, 32 for the XSRF
// key), and keeps the token-signing key (paired with a certificate the
// store does not hold), the internal database's password (the database was
// created with it) and the registry credentials' password (the registry
// checks a password hash the store does not hold), as well as any key it
// does not know.
func TestHarborInternalKeepsWhatItsConsumersCannotFollow(t *testing.T) {
	w := testLab()
	s := w.store["kv/officina/harbor/internal"]
	s.Data["futureKey"] = "kept-as-it-is"
	runShipped(t, w, true)
	old, got := harborInternal(), w.store["kv/officina/harbor/internal"].Data
	for _, k := range []string{"tokenSigningKey", "databasePassword", "registryCredentialsPassword"} {
		if got[k] != old[k] {
			t.Errorf("%s changed", k)
		}
	}
	if got["futureKey"] != "kept-as-it-is" {
		t.Error("a key the rotation does not know changed")
	}
	alnum := regexp.MustCompile(`^[A-Za-z0-9]+$`)
	for k, n := range map[string]int{"coreSecret": 16, "jobserviceSecret": 16, "xsrfKey": 32, "registrySecret": 32, "valkeyPassword": 32} {
		if got[k] == old[k] || len(got[k]) != n || !alnum.MatchString(got[k]) {
			t.Errorf("%s: not renewed as %d letters and digits (%d characters)", k, n, len(got[k]))
		}
	}
	if v := w.store["kv/officina/argocd/server-key"].Data["server.secretkey"]; v == "old-argocd-key" || len(v) != 48 {
		t.Errorf("argocd server key not renewed as 48 characters (%d)", len(v))
	}
}

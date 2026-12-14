// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// shippedInventory is the managed secret inventory the platform ships.
const shippedInventory = "../../../charts/platform/handshake/managed-secrets.yaml"

// The secret rotation logs in with the handshake's role. For each entry it
// rotates it reads the value and its custom metadata (the age) and writes a
// new version with its metadata; it reads the handshake's own client secret
// first, and the registry's sign-on update reads and writes the registry's
// admin password. The handshake's policy allows every one of these
// requests.
func TestHandshakePolicyAllowsEveryRotationRequest(t *testing.T) {
	inv, err := openbao.LoadManagedSecrets(shippedInventory)
	if err != nil {
		t.Fatal(err)
	}
	policy := openbao.Policies()["officina-handshake"]
	type request struct{ path, capability, why string }
	var requests []request
	add := func(entry, why string, write bool) {
		rest := strings.TrimPrefix(entry, "kv/")
		caps := []string{"read"}
		if write {
			caps = append(caps, "create", "update")
		}
		for _, c := range caps {
			requests = append(requests, request{"kv/data/" + rest, c, why}, request{"kv/metadata/" + rest, c, why})
		}
	}
	add("kv/officina/keycloak/handshake-client", "the handshake's own client secret", false)
	rotated := 0
	for _, e := range inv {
		if e.Path == "" || !slices.Contains([]string{"keycloak-grace", "dual-key", "regenerate-and-roll"}, e.Rotation) {
			continue
		}
		rotated++
		add(e.Path, e.Name, true)
		if e.Name == "sso-harbor" {
			add("kv/officina/harbor/admin", "sso-harbor: the registry's sign-on update", true)
		}
	}
	if rotated < 8 {
		t.Fatalf("only %d rotated entries in %s", rotated, shippedInventory)
	}
	for _, r := range requests {
		if !policyAllows(policy, r.path, r.capability) {
			t.Errorf("the handshake's policy does not allow %s on %s (%s)", r.capability, r.path, r.why)
		}
	}
}

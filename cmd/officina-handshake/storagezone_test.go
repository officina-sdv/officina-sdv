// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

// --keycloak-zone adds the administrators' identity-provider tokens to the
// trust of the deployer's object store roles.
func TestStorageCommandKeycloakZone(t *testing.T) {
	e := newStorageEnv(t)
	if code, out, errOut := e.run("--keycloak-zone", "lab1.example.org"); code != 0 {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	for _, name := range []string{"evidence-writer", "export-reader"} {
		if trust := e.rgw.Roles[name]["trust"]; !strings.Contains(trust, "oidc-provider/keycloak.lab1.example.org/realms/officina") ||
			!strings.Contains(trust, "officina-admin") {
			t.Errorf("%s trust %s", name, trust)
		}
	}
	if trust := e.rgw.Roles["worm-probe"]["trust"]; strings.Contains(trust, "keycloak") {
		t.Errorf("worm-probe trusts the identity provider: %s", trust)
	}
}

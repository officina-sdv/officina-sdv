// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// Stage 3 receives the lab CA certificate, which Argo CD trusts for the
// identity provider's issuer.
func TestStage3PassesTheLabCACertificate(t *testing.T) {
	const pem = "-----BEGIN CERTIFICATE-----\nlab-ca\n-----END CERTIFICATE-----\n"
	v, err := stages.Stage3Inputs(labConfig(), repoLockFile(t), stages.Stage3Files{}, stages.Stage3Options{Signed: true, LabCACertificate: pem})
	if err != nil {
		t.Fatal(err)
	}
	if v["lab_ca_certificate"] != pem {
		t.Errorf("lab_ca_certificate %q", v["lab_ca_certificate"])
	}
}

// Argo CD signs users in only through the identity provider: the public
// client argocd with PKCE and no client secret, the groups scope, the lab
// CA, and RBAC from the permission table with no default role.
func TestArgoCDSingleSignOn(t *testing.T) {
	tf, err := os.ReadFile("../../tofu/stage3-foundation/argocd.tf")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"oidc.config"`, `issuer`, `"https://keycloak.${var.dns_zone}/realms/officina"`, `clientID`, `"argocd"`,
		`enablePKCEAuthentication = true`, `requestedScopes`, `"groups"`, `rootCA`, `var.lab_ca_certificate`,
	} {
		if !strings.Contains(string(tf), want) {
			t.Errorf("argocd.tf lacks %s", want)
		}
	}
	if strings.Contains(string(tf), "clientSecret") {
		t.Error("argocd.tf sets a client secret for the public client")
	}
	vars, err := os.ReadFile("../../tofu/stage3-foundation/variables.tf")
	if err != nil || !strings.Contains(string(vars), `variable "lab_ca_certificate"`) {
		t.Errorf("variables.tf lacks lab_ca_certificate: %v", err)
	}

	data, err := os.ReadFile("../../tofu/stage3-foundation/values/argocd.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var vals struct {
		Configs struct {
			RBAC map[string]string `yaml:"rbac"`
		} `yaml:"configs"`
	}
	if err := yaml.Unmarshal(data, &vals); err != nil {
		t.Fatal(err)
	}
	if def, ok := vals.Configs.RBAC["policy.default"]; !ok || def != "" {
		t.Errorf("policy.default %q (set %v), want empty", def, ok)
	}
	if vals.Configs.RBAC["scopes"] != "[groups]" {
		t.Errorf("scopes %q, want [groups]", vals.Configs.RBAC["scopes"])
	}
	var grants []string
	for _, line := range strings.Split(vals.Configs.RBAC["policy.csv"], "\n") {
		if f := strings.Split(strings.ReplaceAll(line, " ", ""), ","); len(f) == 3 && f[0] == "g" {
			grants = append(grants, f[1]+"="+f[2])
		}
	}
	slices.Sort(grants)
	want := []string{
		"officina-admin=role:admin", "officina-auditor=role:readonly", "officina-integrator=role:readonly",
		"officina-tenant-admin=role:readonly", "officina-viewer=role:readonly",
	}
	if !slices.Equal(grants, want) {
		t.Errorf("policy.csv group grants %v, want %v", grants, want)
	}
}

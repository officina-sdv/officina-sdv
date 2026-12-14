// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestKeycloakUpstreamImageStartup(t *testing.T) {
	_, values := handshakeApp(t, renderRootDocs(t), "identity")
	docs := renderChartDocs(t, "charts/platform/identity", "identity", "keycloak", values)
	kc := named(docs, "Keycloak", "keycloak")
	// The operator treats an explicit image as prebuilt unless this is a boolean false.
	// Missing, true and the string "false" must all fail this regression.
	prebuilt, present := dig(kc, "spec", "startOptimized").(bool)
	if !present || prebuilt {
		t.Errorf("upstream image requires explicit boolean startOptimized=false, got %v", dig(kc, "spec", "startOptimized"))
	}
	for _, check := range []struct {
		path []string
		want any
	}{
		{[]string{"spec", "image"}, "harbor.lab1.example.org/officina-mirror/keycloak/keycloak@sha256:a78d6b79572168cb25886b80a8b5b8d4ed4390743e3eecb810538683e209dd6b"},
		{[]string{"spec", "db", "usernameSecret", "name"}, "keycloak-db"},
		{[]string{"spec", "db", "usernameSecret", "key"}, "username"},
		{[]string{"spec", "db", "passwordSecret", "name"}, "keycloak-db"},
		{[]string{"spec", "db", "passwordSecret", "key"}, "password"},
		{[]string{"spec", "hostname", "hostname"}, "https://keycloak.lab1.example.org"},
		{[]string{"spec", "hostname", "strict"}, true},
		{[]string{"spec", "truststores", "lab-ca", "configMap", "name"}, "lab-ca"},
	} {
		if got := dig(kc, check.path...); got != check.want {
			t.Errorf("%v = %v, want %v", check.path, got, check.want)
		}
	}
	// Startup must use the supported CR field, without replacing operator arguments.
	containers := anyList(dig(kc, "spec", "unsupported", "podTemplate", "spec", "containers"))
	for _, raw := range containers {
		c := raw.(map[string]any)
		if c["command"] != nil || c["args"] != nil {
			t.Error("startup overrides operator command or args")
		}
	}
	data, err := os.ReadFile("../../../../charts/platform/identity/crds/keycloaks.k8s.keycloak.org-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd map[string]any
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatal(err)
	}
	versionSupported := false
	for _, raw := range anyList(dig(crd, "spec", "versions")) {
		v := raw.(map[string]any)
		if v["served"] != true {
			continue
		}
		if "k8s.keycloak.org/"+v["name"].(string) == kc["apiVersion"] {
			versionSupported = true
		}
		if dig(v, "schema", "openAPIV3Schema", "properties", "spec", "properties", "startOptimized", "type") != "boolean" {
			t.Errorf("served version %v lacks supported startup boolean", v["name"])
		}
	}
	if !versionSupported {
		t.Fatal("rendered Keycloak API version is not served by locked CRD")
	}
}

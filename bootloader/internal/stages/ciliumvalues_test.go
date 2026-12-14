// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"testing"

	"sigs.k8s.io/yaml"
)

// The deployer renders the Cilium chart offline with the Helm SDK, where
// the Gateway API is never among the cluster's API versions. With the
// chart's default "auto", the GatewayClass cilium is then not rendered, no
// controller takes the lab's Gateway and it never gets an address. The
// Cilium values create it unconditionally.
func TestCiliumValuesCreateTheGatewayClass(t *testing.T) {
	data, err := os.ReadFile("../../addons/cilium/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		GatewayAPI struct {
			Enabled      bool `json:"enabled"`
			GatewayClass struct {
				Create any `json:"create"`
			} `json:"gatewayClass"`
		} `json:"gatewayAPI"`
	}
	if err := yaml.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if !v.GatewayAPI.Enabled {
		t.Fatal("gatewayAPI.enabled is not true")
	}
	if c := v.GatewayAPI.GatewayClass.Create; c != "true" {
		t.Errorf("gatewayAPI.gatewayClass.create is %#v, want \"true\"", c)
	}
}

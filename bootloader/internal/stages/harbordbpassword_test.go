// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"testing"

	yamlv3 "go.yaml.in/yaml/v3"
)

// Harbor's database password reaches the release write-only, and only when
// its revision changes: on every later upgrade the value is absent. The
// chart then keeps the password of its existing Secret only when the value
// is empty; with the chart's default ("changeit") an upgrade rewrote the
// Secrets and core could no longer sign in to its database.
func TestHarborUpgradesKeepTheDatabasePassword(t *testing.T) {
	data, err := os.ReadFile("../../tofu/stage3-foundation/values/harbor.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Database struct {
			Type     string `yaml:"type"`
			Internal struct {
				Password *string `yaml:"password"`
			} `yaml:"internal"`
		} `yaml:"database"`
	}
	if err := yamlv3.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if p := v.Database.Internal.Password; p == nil || *p != "" {
		t.Errorf("values/harbor.yaml: database.internal.password %v, want an explicit empty string", p)
	}
}

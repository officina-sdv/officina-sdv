// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"slices"
	"testing"
)

// On a test lab the conformance runner reads secret metadata, never a
// value, with the role officina-conformance, bound to the service account
// officina-conformance of the namespace officina-conformance.
func TestConformanceRunnerRoleReadsMetadataOnly(t *testing.T) {
	e := newSetupEnv(t)
	runSetupWith(t, e, "run1", true)
	b := e.bao
	r := b.roles["officina-conformance"]
	if r == nil {
		t.Fatal("role officina-conformance missing on a test lab")
	}
	if got := strList(r["bound_service_account_names"]); !slices.Equal(got, []string{"officina-conformance"}) {
		t.Errorf("role officina-conformance service accounts %v, want [officina-conformance]", got)
	}
	if got := strList(r["bound_service_account_namespaces"]); !slices.Equal(got, []string{"officina-conformance"}) {
		t.Errorf("role officina-conformance namespaces %v, want [officina-conformance]", got)
	}
	if got := strList(r["token_policies"]); !slices.Equal(got, []string{"officina-conformance"}) {
		t.Errorf("role officina-conformance policies %v, want [officina-conformance]", got)
	}
	if r["audience"] != "openbao" {
		t.Errorf("role officina-conformance audience %v, want openbao", r["audience"])
	}
	p := b.policies["officina-conformance"]
	if p == "" {
		t.Fatal("policy officina-conformance missing on a test lab")
	}
	for _, c := range []struct {
		path, capability string
		want             bool
	}{
		{"kv/metadata/officina/sso/harbor", "read", true},
		{"kv/metadata/officina/sso/", "list", true},
		{"kv/metadata/officina/harbor/admin", "read", true},
		{"kv/metadata/officina/sso/harbor", "update", false},
		{"kv/metadata/officina/sso/harbor", "delete", false},
		{"kv/data/officina/sso/harbor", "read", false},
		{"kv/data/officina/harbor/admin", "read", false},
		{"kv/data/officina/smoke/canary", "read", false},
		{"kv/data/officina/handover/first-admin", "read", false},
		{"kv/destroy/officina/sso/harbor", "update", false},
		{"kv/metadata/other/x", "read", false},
		{"sys/policies/acl/officina-conformance", "update", false},
		{"auth/token/create", "update", false},
		{"transit/sign/officina-platform", "update", false},
	} {
		if got := policyAllows(p, c.path, c.capability); got != c.want {
			t.Errorf("policy officina-conformance: %s on %s = %v, want %v", c.capability, c.path, got, c.want)
		}
	}
}

func TestNoConformanceRunnerRoleOnOtherLabs(t *testing.T) {
	e := newSetupEnv(t)
	e.bao.roles["officina-conformance"] = map[string]any{"bound_service_account_names": []any{"officina-conformance"}}
	e.bao.policies["officina-conformance"] = "path \"kv/*\" {\n  capabilities = [\"read\"]\n}\n"
	runSetupWith(t, e, "run1", false)
	if e.bao.roles["officina-conformance"] != nil {
		t.Error("role officina-conformance left on a lab without conformance")
	}
	if _, ok := e.bao.policies["officina-conformance"]; ok {
		t.Error("policy officina-conformance left on a lab without conformance")
	}
}

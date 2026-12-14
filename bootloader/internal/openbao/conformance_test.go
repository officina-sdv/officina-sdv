// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"context"
	"slices"
	"testing"
)

// runSetupWith runs the stage-3 setup of a run on a test lab or not.
func runSetupWith(t *testing.T, e *setupEnv, runID string, conformance bool) {
	t.Helper()
	s := e.setup(runID)
	s.ConformanceEnabled = conformance
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatalf("setup: %v", err)
	}
}

// On a test lab, the scenarios read and write under kv/officina/smoke/ with
// the role officina-smoke, bound to the default service account of
// officina-smoke, and nothing else.
func TestConformanceRoleOnTestLabs(t *testing.T) {
	e := newSetupEnv(t)
	runSetupWith(t, e, "run1", true)
	b := e.bao
	r := b.roles["officina-smoke"]
	if r == nil {
		t.Fatal("role officina-smoke missing on a test lab")
	}
	if got := strList(r["bound_service_account_names"]); !slices.Equal(got, []string{"default"}) {
		t.Errorf("role officina-smoke service accounts %v, want [default]", got)
	}
	if got := strList(r["bound_service_account_namespaces"]); !slices.Equal(got, []string{"officina-smoke"}) {
		t.Errorf("role officina-smoke namespaces %v, want [officina-smoke]", got)
	}
	if got := strList(r["token_policies"]); !slices.Equal(got, []string{"officina-smoke"}) {
		t.Errorf("role officina-smoke policies %v, want [officina-smoke]", got)
	}
	p := b.policies["officina-smoke"]
	if p == "" {
		t.Fatal("policy officina-smoke missing on a test lab")
	}
	for _, c := range []struct {
		path, capability string
		want             bool
	}{
		{"kv/data/officina/smoke/canary", "create", true},
		{"kv/data/officina/smoke/canary", "read", true},
		{"kv/data/officina/smoke/canary", "update", true},
		{"kv/data/officina/smoke/canary", "delete", true},
		{"kv/metadata/officina/smoke/canary", "read", true},
		{"kv/metadata/officina/smoke/canary", "list", true},
		{"kv/metadata/officina/smoke/canary", "delete", true},
		{"kv/metadata/officina/smoke/canary", "update", false},
		{"kv/destroy/officina/smoke/canary", "update", false},
		{"kv/data/officina/sso/argocd", "read", false},
		{"kv/data/officina/harbor/admin", "read", false},
		{"kv/data/officina/handover/first-admin", "read", false},
		{"kv/data/officina/smokers", "read", false},
		{"sys/policies/acl/officina-smoke", "update", false},
		{"auth/token/create", "update", false},
		{"transit/sign/officina-platform", "update", false},
	} {
		if got := policyAllows(p, c.path, c.capability); got != c.want {
			t.Errorf("policy officina-smoke: %s on %s = %v, want %v", c.capability, c.path, got, c.want)
		}
	}
	// The platform roles are unchanged.
	for _, role := range []string{"external-secrets", "officina-handshake", "officina-bootloader"} {
		if b.roles[role] == nil {
			t.Errorf("role %s missing", role)
		}
	}
}

func TestNoConformanceRoleOnOtherLabs(t *testing.T) {
	e := newSetupEnv(t)
	runSetupWith(t, e, "run1", false)
	if e.bao.roles["officina-smoke"] != nil || e.bao.policies["officina-smoke"] != "" {
		t.Error("role or policy officina-smoke exists on a lab without conformance")
	}
	if e.bao.roles["officina-handshake"] == nil {
		t.Error("platform roles missing")
	}
}

// A configuration without conformance removes a role and policy left in
// the storage (for example by an earlier configuration of the same lab).
func TestConformanceRoleRemovedWhenDisabled(t *testing.T) {
	e := newSetupEnv(t)
	e.bao.roles["officina-smoke"] = map[string]any{"bound_service_account_names": []any{"default"}}
	e.bao.policies["officina-smoke"] = "path \"kv/*\" {\n  capabilities = [\"read\"]\n}\n"
	runSetupWith(t, e, "run1", false)
	if e.bao.roles["officina-smoke"] != nil {
		t.Error("role officina-smoke left on a lab without conformance")
	}
	if _, ok := e.bao.policies["officina-smoke"]; ok {
		t.Error("policy officina-smoke left on a lab without conformance")
	}
}

// A configured OpenBao is not changed again: the deployer holds no root
// token after the configuration, so a later change of conformance.enabled
// does not reach the secret store.
func TestConfiguredOpenBaoKeepsItsConformanceRole(t *testing.T) {
	e := newSetupEnv(t)
	runSetupWith(t, e, "run1", true)
	writes := len(e.bao.writes())
	runSetupWith(t, e, "run2", false)
	if e.bao.roles["officina-smoke"] == nil {
		t.Error("a configured OpenBao was changed")
	}
	if len(e.bao.writes()) != writes {
		t.Errorf("the second run wrote to a configured OpenBao: %d writes", len(e.bao.writes())-writes)
	}
}

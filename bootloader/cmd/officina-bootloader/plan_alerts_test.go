// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// metaFake answers rotatedAt per secret store path.
type metaFake map[string]time.Time

func (m metaFake) RotatedAt(_ context.Context, path string) (time.Time, bool, error) {
	t, ok := m[path]
	return t, ok, nil
}

// freshSecrets returns every rotatable inventory path rotated a day before
// the test clock, except the given ones, which are 31 days old.
func freshSecrets(old ...string) metaFake {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	m := metaFake{}
	for _, p := range []string{
		"kv/officina/sso/argo-workflows", "kv/officina/sso/harbor", "kv/officina/sso/openbao",
		"kv/officina/keycloak/handshake-client", "kv/officina/rgw/audit-collector", "kv/officina/rgw/admin",
		"kv/officina/keycloak/db", "kv/officina/harbor/internal", "kv/officina/argocd/server-key",
		"kv/officina/sso/officina-conformance",
	} {
		m[p] = now.AddDate(0, 0, -1)
	}
	for _, p := range old {
		m[p] = now.AddDate(0, 0, -31)
	}
	return m
}

func planJSON(t *testing.T, r result) planner.Plan {
	t.Helper()
	var p planner.Plan
	if err := json.Unmarshal([]byte(r.stdout), &p); err != nil {
		t.Fatalf("plan JSON: %v\n%s", err, r.stdout)
	}
	return p
}

func TestPlanListsOverdueSecrets(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	e.secretMeta = freshSecrets("kv/officina/sso/harbor")
	r := e.run("plan", "--operator", "jdoe", "--output", "json")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	want := planner.InfraChange{Stage: "stage4", Resource: "secret/sso-harbor", Action: "update", Reason: "max age exceeded"}
	p := planJSON(t, r)
	if !slices.Contains(p.Infrastructure.Changes, want) {
		t.Errorf("changes %v lack %v", p.Infrastructure.Changes, want)
	}
	for _, c := range p.Infrastructure.Changes {
		if strings.HasPrefix(c.Resource, "secret/") && c.Resource != want.Resource {
			t.Errorf("a secret within its age is planned: %v", c)
		}
	}
}

func TestPlanWithSecretsWithinTheirAgeListsNone(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	e.secretMeta = freshSecrets()
	r := e.run("plan", "--operator", "jdoe", "--output", "json")
	for _, c := range planJSON(t, r).Infrastructure.Changes {
		if strings.HasPrefix(c.Resource, "secret/") {
			t.Errorf("planned %v", c)
		}
	}
}

func TestPlanListsOpenAlerts(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	at := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	open := audit.NewAlert(audit.AccountHarborAdmin, at, false)
	acked := audit.NewAlert(audit.AccountUnverifiedIdentity, at.Add(time.Minute), false)
	if err := acked.Acknowledge(audit.Operator{Username: "alice", Verified: true}, []string{"officina-admin"}, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	store := audit.Alerts{Kube: e.kube}
	for _, a := range []audit.Alert{open, acked} {
		if err := store.Raise(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	r := e.run("plan", "--operator", "jdoe")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "warning: break-glass alert "+open.ID+" (harbor/admin, ") || strings.Contains(r.stdout, acked.ID) {
		t.Errorf("plan output does not list exactly the open alert:\n%s", r.stdout)
	}
	r = e.run("plan", "--operator", "jdoe", "--output", "json")
	found := false
	for _, w := range planJSON(t, r).Warnings {
		if w.Name == "alert.open" && strings.Contains(w.Message, open.ID) {
			found = true
		}
	}
	if !found {
		t.Error("no alert.open warning in the JSON plan")
	}
}

func TestStage5RaisesSpooledAlerts(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	publishSigningKey(t, e)
	a := audit.NewAlert(audit.AccountUnverifiedIdentity, time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC), false)
	if err := audit.SpoolAlert(e.state, a); err != nil {
		t.Fatal(err)
	}
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if left, _ := audit.SpooledAlerts(e.state); len(left) != 0 {
		t.Errorf("alerts left in the spool: %d", len(left))
	}
	list, err := audit.Alerts{Kube: e.kube}.List(context.Background())
	if err != nil || len(list) != 1 || list[0].ID != a.ID {
		t.Errorf("alerts in the cluster %v, err %v", list, err)
	}
}

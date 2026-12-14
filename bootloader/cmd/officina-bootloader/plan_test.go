// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

func decodePlan(t *testing.T, stdout string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("plan output is not one JSON document: %v\n%s", err, stdout)
	}
	return doc
}

// requireOnlyLockWrites checks that every Kubernetes write is one of the
// lock Leases, apart from the writes that extra accepts.
func requireOnlyLockWrites(t *testing.T, e *labEnv, extra func(k8stesting.Action) bool) {
	t.Helper()
	for _, a := range e.kubeWrites() {
		if a.GetResource().Resource == "secrets" {
			t.Errorf("plan wrote an OpenTofu state Secret or another Secret: %s", describe(a))
			continue
		}
		if isLockWrite(a) || (extra != nil && extra(a)) {
			continue
		}
		t.Errorf("unexpected Kubernetes write: %s", describe(a))
	}
}

func TestPlanFreshLabWritesNothing(t *testing.T) {
	e := newLabEnv(t, "fresh", true)
	r := e.run("plan", "--operator", "jdoe", "--output", "json")
	if r.code != exitOK {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitOK, r.stderr)
	}
	doc := decodePlan(t, r.stdout)
	if doc["changeCount"] != float64(18) {
		t.Errorf("changeCount %v, want 18 (the fresh samples)", doc["changeCount"])
	}
	gitops, _ := doc["gitops"].(map[string]any)
	changes, _ := gitops["changes"].([]any)
	if len(changes) == 0 {
		t.Error("a fresh lab plan lists no applications to be created")
	}
	for _, c := range changes {
		if m := c.(map[string]any); m["reason"] != "to be created" {
			t.Errorf("fresh lab GitOps change %v", m)
		}
	}

	e.requireNoServerWrite()
	if n := len(e.kube.Actions()); n != 0 {
		t.Errorf("plan on a fresh lab made %d Kubernetes calls", n)
	}
	if n := len(e.store.Requests()); n != 0 {
		t.Errorf("plan on a fresh lab made %d S3 calls", n)
	}
	e.requirePendingRecordKept()

	// The audit events stay spooled on the state volume, the earlier one
	// unchanged, with this run's events next to it.
	spooled, err := os.ReadFile(filepath.Join(e.state, "audit-spool", spooledEventID+".ndjson"))
	if err != nil || !bytes.Equal(spooled, e.spooledEvent) {
		t.Errorf("the spooled audit event was lost or changed: %v", err)
	}
	var spool strings.Builder
	entries, _ := os.ReadDir(filepath.Join(e.state, "audit-spool"))
	for _, en := range entries {
		b, _ := os.ReadFile(filepath.Join(e.state, "audit-spool", en.Name()))
		spool.Write(b)
	}
	if !strings.Contains(spool.String(), `"deployer.plan"`) {
		t.Error("the plan run's audit events were not spooled")
	}

	// Local state: the installation record of the new install cycle.
	b, err := os.ReadFile(filepath.Join(e.state, "install-state.json"))
	if err != nil {
		t.Fatalf("install-state.json: %v", err)
	}
	var st map[string]any
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if st["labName"] != "lab1" || st["firstPlanAt"] == nil || st["firstPlanAt"] == "" {
		t.Errorf("install-state.json %s", b)
	}
	for _, p := range e.tofu.planFiles {
		if !strings.HasPrefix(p, e.state+string(filepath.Separator)) {
			t.Errorf("OpenTofu plan file %s is outside the state volume", p)
		}
	}
}

func TestPlanInstalledLabWritesOnlyLocksAndAudit(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	r := e.run("plan", "--output", "json")
	if r.code != exitOK {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitOK, r.stderr)
	}
	doc := decodePlan(t, r.stdout)
	if doc["changeCount"] != float64(0) {
		t.Errorf("changeCount %v, want 0", doc["changeCount"])
	}
	if op, _ := doc["operator"].(map[string]any); op["username"] != "jdoe" || op["verified"] != true {
		t.Errorf("operator %v, want the verified sign-in", op)
	}

	e.requireNoServerWrite()
	e.requireRunLeaseTaken()
	requireOnlyLockWrites(t, e, nil)
	e.requireLocksReleased()
	if len(e.tofu.planFiles) == 0 {
		t.Error("no OpenTofu plan was made")
	}
	for _, p := range e.tofu.planFiles {
		if !strings.HasPrefix(p, e.state+string(filepath.Separator)) {
			t.Errorf("OpenTofu plan file %s is outside the state volume", p)
		}
	}

	bodies := e.requireOnlyAuditUploads()
	if !strings.Contains(bodies, spooledEventID) {
		t.Error("the spooled audit event was not uploaded")
	}
	if !strings.Contains(bodies, `"deployer.plan"`) {
		t.Error("the plan run's own audit events were not uploaded")
	}
	e.requirePendingRecordKept()
}

func TestPlanBlockerReleasesLocks(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.preflightEnv = planner.Environment{ApplyBlockers: []planner.Blocker{{Name: "ca.changed",
		Reason: "certificateAuthority: changing the certificate authority of an installed lab is not supported"}}}
	r := e.run("plan", "--output", "json")
	if r.code != exitEnvironment {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitEnvironment, r.stderr)
	}
	doc := decodePlan(t, r.stdout)
	if b, _ := doc["applyBlockers"].([]any); len(b) != 1 || b[0].(map[string]any)["name"] != "ca.changed" {
		t.Errorf("applyBlockers %v", doc["applyBlockers"])
	}
	e.requireNoServerWrite()
	requireOnlyLockWrites(t, e, nil)
	e.requireLocksReleased()
	e.requireOnlyAuditUploads()
	e.requirePendingRecordKept()
}

func TestPlanUnverifiedIdentityDuringOutage(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.signInErr = fmt.Errorf("device sign-in: %w", errIdentityUnavailable)
	r := e.run("plan", "--unverified-identity", "--operator", "jdoe",
		"--reason", "identity provider down during the storage repair", "--output", "json")
	if r.code != exitOK {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitOK, r.stderr)
	}
	if op, _ := decodePlan(t, r.stdout)["operator"].(map[string]any); op["verified"] != false || op["declaredName"] != "jdoe" {
		t.Errorf("operator %v, want unverified with the declared name", op)
	}

	alertWrite := func(a k8stesting.Action) bool {
		if a.GetNamespace() != systemNS {
			return false
		}
		switch a.GetResource().Resource {
		case "events":
			return a.GetVerb() == "create"
		case "configmaps":
			return actionName(a) == "break-glass-alerts" && (a.GetVerb() == "create" || a.GetVerb() == "update" || a.GetVerb() == "patch")
		}
		return false
	}
	e.requireNoServerWrite()
	requireOnlyLockWrites(t, e, alertWrite)
	e.requireLocksReleased()

	ctx := context.Background()
	events, err := e.kube.CoreV1().Events(systemNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range events.Items {
		if ev.Reason == "UnverifiedIdentityRun" {
			n++
			if ev.Type != corev1.EventTypeWarning {
				t.Errorf("UnverifiedIdentityRun event of type %q, want Warning", ev.Type)
			}
		}
	}
	if n != 1 || len(events.Items) != 1 {
		t.Errorf("%d UnverifiedIdentityRun events of %d events, want exactly one", n, len(events.Items))
	}
	cm, err := e.kube.CoreV1().ConfigMaps(systemNS).Get(ctx, "break-glass-alerts", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("break-glass-alerts: %v", err)
	}
	if len(cm.Data) != 1 {
		t.Errorf("break-glass-alerts holds %d entries, want exactly one", len(cm.Data))
	}

	bodies := e.requireOnlyAuditUploads()
	for _, want := range []string{`"deployer.unverified-identity"`, `"deployer.plan"`, spooledEventID} {
		if !strings.Contains(bodies, want) {
			t.Errorf("uploaded audit events lack %s", want)
		}
	}
	e.requirePendingRecordKept()
}

func TestPlanUnverifiedIdentityRefusedWhileProviderHealthy(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	r := e.run("plan", "--unverified-identity", "--operator", "jdoe", "--reason", "trying to skip the sign-in")
	if r.code != exitNotAuthorised {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitNotAuthorised, r.stderr)
	}
	if len(e.ssh.Calls()) != 0 {
		t.Errorf("a refused run reached the servers: %+v", e.ssh.Calls())
	}
	for _, a := range e.kubeWrites() {
		if !isLockWrite(a) {
			t.Errorf("a refused run wrote %s", describe(a))
		}
	}
	e.requireLocksReleased()
	e.requirePendingRecordKept()
}

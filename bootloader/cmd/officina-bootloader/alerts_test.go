// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
)

// raiseAlerts stores an open harbor/admin alert, an open
// deployer/unverified-identity alert and an acknowledged one.
func raiseAlerts(t *testing.T, e *labEnv) (harbor, unverified, acked audit.Alert) {
	t.Helper()
	at := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	harbor = audit.NewAlert(audit.AccountHarborAdmin, at, false)
	harbor.MarkRotated(at.Add(time.Minute))
	unverified = audit.NewAlert(audit.AccountUnverifiedIdentity, at.Add(2*time.Minute), false)
	unverified.Operator = audit.AlertOperator{DeclaredName: "jdoe", OSUser: "officina", Reason: "identity provider down", RunID: "01JBQ5X3Z9K8M2N4P6R7T0V1W3"}
	acked = audit.NewAlert(audit.AccountUnverifiedIdentity, at.Add(3*time.Minute), false)
	if err := acked.Acknowledge(audit.Operator{Username: "alice", Verified: true}, []string{"officina-admin"}, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, a := range []audit.Alert{harbor, unverified, acked} {
		if err := (audit.Alerts{Kube: e.kube}).Raise(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	e.kube.ClearActions()
	return harbor, unverified, acked
}

// alerts list shows the open alerts, deployer/unverified-identity ones
// too, to administrators and auditors; it writes nothing on a server or in
// the cluster and takes no lock.
func TestAlertsListForAdministratorsAndAuditors(t *testing.T) {
	for _, role := range []string{"officina-admin", "officina-auditor"} {
		t.Run(role, func(t *testing.T) {
			e := newLabEnv(t, "zero-change", false)
			e.signInRoles = []string{role}
			harbor, unverified, acked := raiseAlerts(t, e)
			r := e.run("alerts", "list", "--output", "json")
			if r.code != exitOK {
				t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
			}
			var doc struct {
				Alerts []audit.Alert `json:"alerts"`
			}
			if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
				t.Fatalf("output is not one JSON document: %v\n%s", err, r.stdout)
			}
			var ids []string
			for _, a := range doc.Alerts {
				ids = append(ids, a.ID)
			}
			if len(ids) != 2 || ids[0] != harbor.ID || ids[1] != unverified.ID {
				t.Errorf("listed %v, want the open alerts %s and %s (not %s)", ids, harbor.ID, unverified.ID, acked.ID)
			}
			if w := e.kubeWrites(); len(w) != 0 {
				t.Errorf("alerts list wrote %s", describe(w[0]))
			}
			e.requireNoServerWrite()
			text := e.run("alerts", "list")
			if text.code != exitOK || !strings.Contains(text.stdout, unverified.ID) || !strings.Contains(text.stdout, "deployer/unverified-identity") {
				t.Errorf("text output:\n%s", text.stdout)
			}
		})
	}
}

func TestAlertsListRefusedForViewer(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.signInRoles = []string{"officina-viewer"}
	raiseAlerts(t, e)
	r := e.run("alerts", "list")
	if r.code != exitNotAuthorised {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitNotAuthorised, r.stderr)
	}
	if strings.Contains(r.stdout, "harbor/admin") {
		t.Error("a refused alerts list printed alerts")
	}
}

// alerts ack closes an open alert for a verified administrator only, and
// is audited.
func TestAlertsAckByVerifiedAdministrator(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	_, unverified, _ := raiseAlerts(t, e)
	r := e.run("alerts", "ack", unverified.ID)
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	list, err := audit.Alerts{Kube: e.kube}.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.ID == unverified.ID && (a.AcknowledgedBy != "jdoe" || a.State() != audit.StateClosed) {
			t.Errorf("alert after ack: by %q state %s", a.AcknowledgedBy, a.State())
		}
	}
	if evs := uploadedEvents(t, e, "deployer.alerts-ack"); len(evs) != 1 {
		t.Errorf("%d deployer.alerts-ack audit events, want one", len(evs))
	} else if d, _ := evs[0]["what"].(map[string]any); fmt.Sprint(d["target"]) != unverified.ID {
		t.Errorf("ack event target %v, want the alert", d["target"])
	}
	e.requireNoServerWrite()
}

func TestAlertsAckRefusals(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.signInRoles = []string{"officina-auditor"}
	_, unverified, _ := raiseAlerts(t, e)
	if r := e.run("alerts", "ack", unverified.ID); r.code != exitNotAuthorised {
		t.Errorf("auditor ack: exit %d, want %d", r.code, exitNotAuthorised)
	}

	e = newLabEnv(t, "zero-change", false)
	_, unverified, _ = raiseAlerts(t, e)
	if r := e.run("alerts", "ack", "01JBQ0000000000000000000ZZ"); r.code == exitOK {
		t.Error("an unknown alert was acknowledged")
	}

	// Never with --unverified-identity, even while the identity provider
	// is down: no certificate, no SSH session.
	e = newLabEnv(t, "zero-change", false)
	_, unverified, _ = raiseAlerts(t, e)
	e.signInErr = fmt.Errorf("device sign-in: %w", errIdentityUnavailable)
	r := e.run("alerts", "ack", unverified.ID, "--unverified-identity", "--operator", "jdoe",
		"--reason", "identity provider down during the storage repair")
	if r.code != exitNotAuthorised {
		t.Fatalf("unverified ack: exit %d, want %d; stderr %s", r.code, exitNotAuthorised, r.stderr)
	}
	if e.certCalls != 0 || len(e.ssh.Calls()) != 0 {
		t.Errorf("a refused acknowledgement requested %d certificates and made %d SSH calls", e.certCalls, len(e.ssh.Calls()))
	}
	list, _ := audit.Alerts{Kube: e.kube}.List(context.Background())
	for _, a := range list {
		if a.ID == unverified.ID && a.AcknowledgedAt != "" {
			t.Error("the unverified acknowledgement closed the alert")
		}
	}
}

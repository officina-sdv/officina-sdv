// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
)

var alertTime = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

var verifiedAdmin = audit.Operator{Username: "alice", Verified: true}

func TestRotationJobPerAccount(t *testing.T) {
	for account, job := range map[string]string{
		audit.AccountHarborAdmin:        "rotate-harbor-admin",
		audit.AccountKeycloakBreakGlass: "rotate-keycloak-break-glass",
		audit.AccountUnverifiedIdentity: "",
	} {
		a := audit.NewAlert(account, alertTime, false)
		if a.RotationJob != job {
			t.Errorf("%s: rotation job %q, want %q", account, a.RotationJob, job)
		}
		want := audit.RotationPending
		if account == audit.AccountUnverifiedIdentity {
			want = audit.RotationNotApplicable
		}
		if a.Rotation.Status != want || a.ID == "" || a.Time != alertTime.Format(time.RFC3339) || a.Account != account {
			t.Errorf("%s: new alert %+v", account, a)
		}
	}
}

func TestExpectedLoginClosesAfterRotation(t *testing.T) {
	for _, account := range []string{audit.AccountHarborAdmin, audit.AccountKeycloakBreakGlass} {
		a := audit.NewAlert(account, alertTime, true)
		if a.State() != audit.StateRaised {
			t.Errorf("%s: state %s, want raised", account, a.State())
		}
		a.MarkRotated(alertTime.Add(time.Minute))
		if a.State() != audit.StateClosed || a.Rotation.Status != audit.RotationDone || a.Rotation.RotatedAt == "" {
			t.Errorf("%s: after rotation %s %+v, want closed", account, a.State(), a.Rotation)
		}
	}
}

func TestUnexpectedLoginStaysOpenUntilAcknowledged(t *testing.T) {
	for _, account := range []string{audit.AccountHarborAdmin, audit.AccountKeycloakBreakGlass} {
		a := audit.NewAlert(account, alertTime, false)
		a.MarkRotated(alertTime.Add(time.Minute))
		if a.State() != audit.StateOpen {
			t.Fatalf("%s: state %s, want open", account, a.State())
		}
		if len(audit.Unacknowledged([]audit.Alert{a})) != 1 {
			t.Errorf("%s: an open alert is not listed", account)
		}
		if err := a.Acknowledge(verifiedAdmin, []string{"officina-admin"}, alertTime.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if a.State() != audit.StateClosed || a.AcknowledgedBy != "alice" || a.AcknowledgedAt == "" {
			t.Errorf("%s: after ack %s %+v", account, a.State(), a)
		}
		if len(audit.Unacknowledged([]audit.Alert{a})) != 0 {
			t.Errorf("%s: an acknowledged alert is listed", account)
		}
	}
}

// A failed rotation keeps the alert outstanding, so smoke.audit stays red.
func TestFailedRotationStaysOutstanding(t *testing.T) {
	a := audit.NewAlert(audit.AccountKeycloakBreakGlass, alertTime, true)
	a.MarkRotationFailed()
	if a.State() != audit.StateRotationFailed || a.Rotation.Status != audit.RotationFailed {
		t.Fatalf("state %s, rotation %+v", a.State(), a.Rotation)
	}
	if len(audit.Outstanding([]audit.Alert{a})) != 1 {
		t.Error("a failed rotation is not outstanding")
	}
	a.MarkRotated(alertTime.Add(time.Hour))
	if a.State() != audit.StateClosed || len(audit.Outstanding([]audit.Alert{a})) != 0 {
		t.Errorf("a later successful rotation did not close the expected alert: %s", a.State())
	}
}

func TestUnverifiedIdentityAlert(t *testing.T) {
	a := audit.NewAlert(audit.AccountUnverifiedIdentity, alertTime, true)
	if a.Expected {
		t.Error("a deployer/unverified-identity alert is expected")
	}
	if a.State() != audit.StateOpen {
		t.Errorf("state %s, want open", a.State())
	}
	for name, c := range map[string]struct {
		op    audit.Operator
		roles []string
	}{
		"unverified":    {audit.Operator{Username: "bob", DeclaredName: "bob", OSUser: "root"}, []string{"officina-admin"}},
		"auditor":       {audit.Operator{Username: "carol", Verified: true}, []string{"officina-auditor"}},
		"no admin role": {audit.Operator{Username: "dave", Verified: true}, nil},
	} {
		b := a
		if err := b.Acknowledge(c.op, c.roles, alertTime); err == nil || b.State() != audit.StateOpen {
			t.Errorf("%s acknowledged the alert", name)
		}
	}
	if err := a.Acknowledge(verifiedAdmin, []string{"officina-admin"}, alertTime); err != nil || a.State() != audit.StateClosed {
		t.Errorf("verified admin: %v, state %s", err, a.State())
	}
}

func TestAlertsAreEventsAndConfigMapEntries(t *testing.T) {
	kube := fake.NewClientset()
	store := audit.Alerts{Kube: kube}
	ctx := context.Background()
	login := audit.NewAlert(audit.AccountHarborAdmin, alertTime, false)
	login.Address, login.AuditEventID = "10.0.0.7", "01JAUDITEVENT"
	run := audit.NewAlert(audit.AccountUnverifiedIdentity, alertTime, false)
	run.Operator = audit.AlertOperator{DeclaredName: "bob", OSUser: "root", Reason: "identity provider down", RunID: "01JRUN", Operation: "apply"}
	for _, a := range []audit.Alert{login, run} {
		if err := store.Raise(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	events, err := kube.CoreV1().Events(audit.AlertsNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]int{}
	for _, e := range events.Items {
		if e.Type != "Warning" {
			t.Errorf("event %s type %s", e.Name, e.Type)
		}
		reasons[e.Reason]++
	}
	if reasons["BreakGlassLogin"] != 1 || reasons["UnverifiedIdentityRun"] != 1 {
		t.Errorf("event reasons %v", reasons)
	}
	cm, err := kube.CoreV1().ConfigMaps(audit.AlertsNamespace).Get(ctx, audit.AlertsConfigMap, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var stored audit.Alert
	if err := json.Unmarshal([]byte(cm.Data[login.ID]), &stored); err != nil || stored.Account != audit.AccountHarborAdmin || stored.AuditEventID != "01JAUDITEVENT" {
		t.Errorf("ConfigMap entry %q: %v", cm.Data[login.ID], err)
	}
	list, err := store.List(ctx)
	if err != nil || len(list) != 2 || len(audit.Unacknowledged(list)) != 2 {
		t.Fatalf("listed %d, unacknowledged %d, err %v", len(list), len(audit.Unacknowledged(list)), err)
	}
	// An acknowledgement is stored back.
	if err := run.Acknowledge(verifiedAdmin, []string{"officina-admin"}, alertTime.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(ctx, run); err != nil {
		t.Fatal(err)
	}
	list, _ = store.List(ctx)
	if len(audit.Unacknowledged(list)) != 1 {
		t.Errorf("unacknowledged after ack: %d, want 1", len(audit.Unacknowledged(list)))
	}
}

func TestAlertSpool(t *testing.T) {
	state := t.TempDir()
	a := audit.NewAlert(audit.AccountUnverifiedIdentity, alertTime, false)
	if err := audit.SpoolAlert(state, a); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(state, audit.AlertSpoolDir, a.ID+".json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("spooled alert: %v %v", fi, err)
	}
	kube := fake.NewClientset()
	n, err := audit.RaiseSpooled(context.Background(), audit.Alerts{Kube: kube}, state)
	if err != nil || n != 1 {
		t.Fatalf("raised %d, err %v", n, err)
	}
	if left, _ := audit.SpooledAlerts(state); len(left) != 0 {
		t.Errorf("spool not emptied: %d left", len(left))
	}
	list, _ := audit.Alerts{Kube: kube}.List(context.Background())
	if len(list) != 1 || list[0].ID != a.ID {
		t.Errorf("raised alerts %+v", list)
	}
}

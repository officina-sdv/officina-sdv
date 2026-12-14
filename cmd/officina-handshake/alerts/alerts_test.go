// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package alerts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/alerts"
)

// fakeStore keeps the ConfigMap entries and the Warning Events.
type fakeStore struct {
	entries map[string]string
	events  []alerts.Event
}

func (f *fakeStore) Entries(context.Context) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range f.entries {
		out[k] = v
	}
	return out, nil
}

func (f *fakeStore) PutEntry(_ context.Context, id, value string) error {
	f.entries[id] = value
	return nil
}

func (f *fakeStore) CreateEvent(_ context.Context, e alerts.Event) error {
	f.events = append(f.events, e)
	return nil
}

func newStore() *fakeStore { return &fakeStore{entries: map[string]string{}} }

func (f *fakeStore) list(t *testing.T) []alerts.Alert {
	t.Helper()
	var out []alerts.Alert
	for _, v := range f.entries {
		var a alerts.Alert
		if err := json.Unmarshal([]byte(v), &a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

var login = time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)

// The handshake writes alerts in the deployer's format, byte for byte.
func TestAlertFormatFixture(t *testing.T) {
	want, err := os.ReadFile("../../../conformance/testdata/alerts/break-glass-login.json")
	if err != nil {
		t.Fatal(err)
	}
	var a alerts.Alert
	if err := json.Unmarshal(want, &a); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(a)
	if !bytes.Equal(append(got, '\n'), want) {
		t.Errorf("round trip\n got %s\nwant %s", got, want)
	}
}

// A login is expected when a break-glass issue of the same account
// happened at most one hour before it; it then needs no acknowledgement.
func TestRaiseLoginAlert(t *testing.T) {
	s := newStore()
	a, err := alerts.RaiseLogin(context.Background(), s, alerts.Login{Account: alerts.HarborAdmin, Time: login, Address: "10.42.1.17"}, login.Add(-30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !a.Expected || a.Account != "harbor/admin" || a.Rotation.Status != "pending" || a.RotationJob != "rotate-harbor-admin" || a.Time != "2026-10-30T09:00:00Z" {
		t.Errorf("alert %+v", a)
	}
	if len(s.events) != 1 || s.events[0].Reason != "BreakGlassLogin" || s.events[0].Type != "Warning" || !strings.Contains(s.events[0].Message, a.ID) {
		t.Errorf("events %+v", s.events)
	}
	b, err := alerts.RaiseLogin(context.Background(), s, alerts.Login{Account: alerts.KeycloakBreakGlass, Time: login}, login.Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if b.Expected || b.RotationJob != "rotate-keycloak-break-glass" {
		t.Errorf("a login two hours after the issue is expected: %+v", b)
	}
	if c, _ := alerts.RaiseLogin(context.Background(), s, alerts.Login{Account: alerts.HarborAdmin, Time: login.Add(time.Minute)}, time.Time{}); c.Expected {
		t.Error("a login without any issue is expected")
	}
	if _, err := alerts.RaiseLogin(context.Background(), s, alerts.Login{Account: "deployer/unverified-identity", Time: login}, time.Time{}); err == nil {
		t.Error("a login alert of another account was raised")
	}
}

// The rotation job marks the pending alerts of its account rotated.
func TestMarkRotated(t *testing.T) {
	s := newStore()
	ctx := context.Background()
	h, _ := alerts.RaiseLogin(ctx, s, alerts.Login{Account: alerts.HarborAdmin, Time: login}, time.Time{})
	k, _ := alerts.RaiseLogin(ctx, s, alerts.Login{Account: alerts.KeycloakBreakGlass, Time: login}, time.Time{})
	n, err := alerts.MarkRotated(ctx, s, alerts.HarborAdmin, login.Add(time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("marked %d, %v", n, err)
	}
	for _, a := range s.list(t) {
		switch a.ID {
		case h.ID:
			if a.Rotation.Status != "done" || a.Rotation.RotatedAt != "2026-10-30T09:01:00Z" {
				t.Errorf("harbor alert rotation %+v", a.Rotation)
			}
		case k.ID:
			if a.Rotation.Status != "pending" {
				t.Errorf("the keycloak alert was marked: %+v", a.Rotation)
			}
		}
	}
	if n, _ := alerts.MarkRotated(ctx, s, alerts.HarborAdmin, login.Add(2*time.Minute)); n != 0 {
		t.Errorf("a second mark changed %d alerts", n)
	}
}

// After a collector outage the reconciliation raises the logins that the
// stored login records hold and no alert covers.
func TestReconcileRaisesMissedLogins(t *testing.T) {
	s := newStore()
	ctx := context.Background()
	if _, err := alerts.RaiseLogin(ctx, s, alerts.Login{Account: alerts.HarborAdmin, Time: login}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	stored := []alerts.Login{
		{Account: alerts.HarborAdmin, Time: login.Add(20 * time.Second)}, // the same login, seen by the collector
		{Account: alerts.HarborAdmin, Time: login.Add(3 * time.Hour)},    // missed during the outage
		{Account: alerts.KeycloakBreakGlass, Time: login.Add(4 * time.Hour), Address: "10.42.2.3"},
	}
	raised, err := alerts.Reconcile(ctx, s, stored, func(string) time.Time { return time.Time{} })
	if err != nil || raised != 2 {
		t.Fatalf("raised %d, %v", raised, err)
	}
	if len(s.list(t)) != 3 {
		t.Errorf("%d alerts, want 3", len(s.list(t)))
	}
	if raised, _ := alerts.Reconcile(ctx, s, stored, func(string) time.Time { return time.Time{} }); raised != 0 {
		t.Errorf("a second reconciliation raised %d", raised)
	}
}

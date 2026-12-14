// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package alerts raises the BreakGlassAlert of a break-glass login from
// inside the cluster, in the format the deployer reads (one entry of
// ConfigMap officina-system/break-glass-alerts and a Warning Event), marks
// the rotation that follows, and reconciles the stored login records with
// the raised alerts after an outage of the audit collector.
package alerts

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
)

// The break-glass accounts whose logins raise an alert.
const (
	HarborAdmin        = "harbor/admin"
	KeycloakBreakGlass = "keycloak/break-glass"
)

// Where alerts live.
const (
	Namespace = "officina-system"
	ConfigMap = "break-glass-alerts"
)

// expectedWindow is how long after a break-glass issue a login counts as
// the expected use of the issued password.
const expectedWindow = time.Hour

// matchWindow is how far apart a stored login record and an alert may be
// and still be the same login.
const matchWindow = time.Minute

var rotationJobs = map[string]string{
	HarborAdmin:        "rotate-harbor-admin",
	KeycloakBreakGlass: "rotate-keycloak-break-glass",
}

// Operator is who an alert is attributed to.
type Operator struct {
	Username     string `json:"username,omitempty"`
	Verified     bool   `json:"verified"`
	DeclaredName string `json:"declaredName,omitempty"`
	OSUser       string `json:"osUser,omitempty"`
	Reason       string `json:"reason,omitempty"`
	RunID        string `json:"runId,omitempty"`
	Operation    string `json:"operation,omitempty"`
}

// Rotation is the password rotation after the login.
type Rotation struct {
	Status    string `json:"status"`
	RotatedAt string `json:"rotatedAt,omitempty"`
}

// Alert is one BreakGlassAlert; it never holds a password.
type Alert struct {
	ID             string   `json:"id"`
	Time           string   `json:"time"`
	Operator       Operator `json:"operator"`
	Account        string   `json:"account"`
	Address        string   `json:"address,omitempty"`
	Expected       bool     `json:"expected"`
	AuditEventID   string   `json:"auditEventId,omitempty"`
	Rotation       Rotation `json:"rotation"`
	RotationJob    string   `json:"rotationJob,omitempty"`
	AcknowledgedBy string   `json:"acknowledgedBy,omitempty"`
	AcknowledgedAt string   `json:"acknowledgedAt,omitempty"`
}

// Event is the Warning Event of an alert.
type Event struct {
	Name, Reason, Message, Type string
	Time                        time.Time
}

// Store is where alerts live: the ConfigMap entries and the Events.
type Store interface {
	Entries(ctx context.Context) (map[string]string, error)
	PutEntry(ctx context.Context, id, value string) error
	CreateEvent(ctx context.Context, e Event) error
}

// Login is one login with a break-glass account.
type Login struct {
	Account string
	Time    time.Time
	Address string
	// User is the account's user name as the tool records it.
	User string
}

// RaiseLogin raises the alert of a login. It is expected when a
// break-glass issue of the account (issuedAt) happened at most one hour
// before the login; an unexpected one stays open until acknowledged.
func RaiseLogin(ctx context.Context, s Store, l Login, issuedAt time.Time) (Alert, error) {
	job, ok := rotationJobs[l.Account]
	if !ok {
		return Alert{}, fmt.Errorf("no break-glass login alert for account %q", l.Account)
	}
	at := l.Time.UTC()
	expected := !issuedAt.IsZero() && !at.Before(issuedAt) && at.Sub(issuedAt) <= expectedWindow
	user := l.User
	if user == "" {
		user = strings.SplitN(l.Account, "/", 2)[1]
	}
	a := Alert{
		ID: ulid.MustNew(ulid.Timestamp(at), rand.Reader).String(), Time: at.Format(time.RFC3339),
		Operator: Operator{Username: user}, Account: l.Account, Address: l.Address, Expected: expected,
		Rotation: Rotation{Status: "pending"}, RotationJob: job,
	}
	if err := put(ctx, s, a); err != nil {
		return a, err
	}
	msg := fmt.Sprintf("break-glass alert %s: account %s", a.ID, a.Account)
	if !expected {
		msg += ", unexpected"
	}
	return a, s.CreateEvent(ctx, Event{Name: "break-glass-" + strings.ToLower(a.ID), Reason: "BreakGlassLogin", Message: msg, Type: "Warning", Time: at})
}

func put(ctx context.Context, s Store, a Alert) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return s.PutEntry(ctx, a.ID, string(b))
}

func list(ctx context.Context, s Store) ([]Alert, error) {
	entries, err := s.Entries(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(entries))
	for id, v := range entries {
		var a Alert
		if err := json.Unmarshal([]byte(v), &a); err != nil {
			return nil, fmt.Errorf("alert %s: %w", id, err)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// MarkRotated records the rotation of an account's password on its pending
// alerts and returns how many it changed.
func MarkRotated(ctx context.Context, s Store, account string, at time.Time) (int, error) {
	all, err := list(ctx, s)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range all {
		if a.Account != account || a.Rotation.Status != "pending" {
			continue
		}
		a.Rotation = Rotation{Status: "done", RotatedAt: at.UTC().Format(time.RFC3339)}
		if err := put(ctx, s, a); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Reconcile raises an alert for every stored login that no alert of its
// account covers (within a minute), for example logins made while the
// audit collector was down. issuedAt returns an account's last break-glass
// issue.
func Reconcile(ctx context.Context, s Store, stored []Login, issuedAt func(account string) time.Time) (int, error) {
	ids, err := ReconcileIDs(ctx, s, stored, issuedAt)
	return len(ids), err
}

// ReconcileIDs is Reconcile that returns the IDs of the alerts it raised.
func ReconcileIDs(ctx context.Context, s Store, stored []Login, issuedAt func(account string) time.Time) ([]string, error) {
	all, err := list(ctx, s)
	if err != nil {
		return nil, err
	}
	covered := func(l Login) bool {
		for _, a := range all {
			t, err := time.Parse(time.RFC3339, a.Time)
			if err != nil || a.Account != l.Account {
				continue
			}
			if d := t.Sub(l.Time); d < matchWindow && d > -matchWindow {
				return true
			}
		}
		return false
	}
	var ids []string
	for _, l := range stored {
		if covered(l) {
			continue
		}
		a, err := RaiseLogin(ctx, s, l, issuedAt(l.Account))
		if err != nil {
			return ids, err
		}
		all = append(all, a)
		ids = append(ids, a.ID)
	}
	return ids, nil
}

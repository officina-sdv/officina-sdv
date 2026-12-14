// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
)

const certKey = "-----BEGIN EC PRIVATE KEY-----\nCLIENTKEYcanary0123456789\n-----END EC PRIVATE KEY-----\n"

// guardWorld records every SSH certificate request, alert and upload.
type guardWorld struct {
	k           *fakeKeycloak
	certs       int
	alerts      []audit.Alert
	alertErr    error
	uploads     [][]audit.Event
	uploadErr   error
	sleeps      []time.Duration
	state, run  string
	log         bytes.Buffer
	credKeyFile string
}

func newGuardWorld(t *testing.T) *guardWorld {
	t.Helper()
	w := &guardWorld{k: newFakeKeycloak(t, "alice", "officina-admin"), state: t.TempDir(), run: t.TempDir()}
	w.credKeyFile = filepath.Join(w.run, "client.key")
	return w
}

func (w *guardWorld) Raise(_ context.Context, a audit.Alert) error {
	if w.alertErr != nil {
		return w.alertErr
	}
	w.alerts = append(w.alerts, a)
	return nil
}

func (w *guardWorld) deps() identity.UnverifiedDeps {
	return identity.UnverifiedDeps{
		Probe: identity.DeviceProbe{
			Issuer: w.k.issuer(), ClientID: "officina-bootloader", HTTP: w.k.srv.Client(),
			Attempts: 3, Window: 15 * time.Second, Sleep: func(d time.Duration) { w.sleeps = append(w.sleeps, d) },
		},
		Certificate: func(context.Context) (*identity.Credential, error) {
			w.certs++
			if err := os.WriteFile(w.credKeyFile, []byte(certKey), 0o600); err != nil {
				return nil, err
			}
			return &identity.Credential{Kubeconfig: filepath.Join(w.run, "kubeconfig"), KeyFile: w.credKeyFile, NotAfter: time.Now().Add(time.Hour)}, nil
		},
		Alerts: w,
		Upload: func(_ context.Context, events []audit.Event) error {
			if w.uploadErr != nil {
				return w.uploadErr
			}
			w.uploads = append(w.uploads, events)
			return nil
		},
		StateDir: w.state, TokenDir: w.run,
		Now: func() time.Time { return time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC) },
		Log: &w.log,
	}
}

func unverifiedRequest(op string) identity.UnverifiedRequest {
	return identity.UnverifiedRequest{
		Operation: op, Operator: "bob", Reason: "realm officina is broken after an upgrade",
		OSUser: "root", RunID: "01JRUNUNVERIFIED", Lab: "lab1", Installed: true, Unverified: true,
	}
}

func uploadedEvents(w *guardWorld) []audit.Event {
	var out []audit.Event
	for _, b := range w.uploads {
		out = append(out, b...)
	}
	return out
}

func TestUnverifiedRefusedWhileTheProviderIsHealthy(t *testing.T) {
	w := newGuardWorld(t)
	_, err := identity.StartUnverified(context.Background(), unverifiedRequest("apply"), w.deps())
	var ex interface{ ExitCode() int }
	if !errors.As(err, &ex) || ex.ExitCode() != 9 {
		t.Fatalf("error %v, want exit 9", err)
	}
	if err.Error() != "--unverified-identity refused: the identity provider is available; run the command without it and sign in" {
		t.Errorf("message %q", err.Error())
	}
	if w.k.deviceCalls != 1 || w.k.clients[0] != "officina-bootloader" {
		t.Errorf("device authorization requests %d for %v", w.k.deviceCalls, w.k.clients)
	}
	if w.certs != 0 || len(w.alerts) != 0 {
		t.Errorf("refusal after %d SSH certificate requests and %d alerts", w.certs, len(w.alerts))
	}
	ev := uploadedEvents(w)
	if len(ev) != 1 || ev[0].What.Action != audit.ActionUnverifiedIdentity || ev[0].Result != audit.ResultDenied {
		t.Fatalf("events %+v, want one denied deployer.unverified-identity", ev)
	}
}

func TestRefusalEventSpooledWhenTheBucketIsUnreachable(t *testing.T) {
	w := newGuardWorld(t)
	w.uploadErr = errors.New("dial tcp: connection refused")
	if _, err := identity.StartUnverified(context.Background(), unverifiedRequest("apply"), w.deps()); err == nil {
		t.Fatal("accepted while the provider is healthy")
	}
	batches, err := audit.Spooled(w.state)
	if err != nil || len(batches) != 1 {
		t.Fatalf("spooled batches %d, err %v", len(batches), err)
	}
}

func TestProbeAttemptsAtMostThreeWithin15s(t *testing.T) {
	w := newGuardWorld(t)
	w.k.deviceStatus = http.StatusServiceUnavailable
	if _, err := identity.StartUnverified(context.Background(), unverifiedRequest("apply"), w.deps()); err != nil {
		t.Fatal(err)
	}
	if w.k.deviceCalls != 3 {
		t.Errorf("device authorization attempts %d, want 3", w.k.deviceCalls)
	}
	var total time.Duration
	for _, s := range w.sleeps {
		total += s
	}
	if total > 15*time.Second {
		t.Errorf("attempts spread over %s, want at most 15 s", total)
	}
}

func TestUnverifiedAcceptedWhenTheCheckFails(t *testing.T) {
	for name, broken := range map[string]func(w *guardWorld){
		"provider down":       func(w *guardWorld) { w.k.srv.Close() },
		"server error":        func(w *guardWorld) { w.k.deviceStatus = http.StatusInternalServerError },
		"client disabled":     func(w *guardWorld) { w.k.deviceError = "unauthorized_client" },
		"realm returns 404":   func(w *guardWorld) { w.k.deviceStatus = http.StatusNotFound },
		"bad gateway at edge": func(w *guardWorld) { w.k.deviceStatus = http.StatusBadGateway },
	} {
		t.Run(name, func(t *testing.T) {
			w := newGuardWorld(t)
			broken(w)
			run, err := identity.StartUnverified(context.Background(), unverifiedRequest("apply"), w.deps())
			if err != nil {
				t.Fatal(err)
			}
			if w.certs != 1 || run.Credential == nil || run.Credential.KeyFile != w.credKeyFile {
				t.Fatalf("credential %+v after %d certificate requests, want the SSH client certificate", run.Credential, w.certs)
			}
			for _, f := range files(t, w.run) {
				if f != w.credKeyFile {
					t.Errorf("unexpected file in the run directory: %s (no token may be there)", f)
				}
			}
			op := run.Operator
			if op.Verified || op.OSUser != "root" || op.DeclaredName != "bob" {
				t.Errorf("operator %+v", op)
			}
			start, err := run.Run.Start(time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if start.Who.Verified || start.Who.OSUser != "root" || start.Who.DeclaredName != "bob" || !start.Who.BreakGlass || start.Who.Reason != unverifiedRequest("apply").Reason {
				t.Errorf("run events carry %+v", start.Who)
			}
			var accepted []audit.Event
			for _, e := range uploadedEvents(w) {
				if e.What.Action == audit.ActionUnverifiedIdentity {
					accepted = append(accepted, e)
				}
			}
			if len(accepted) != 1 || accepted[0].Result != audit.ResultSuccess || !accepted[0].Who.BreakGlass {
				t.Fatalf("deployer.unverified-identity events %+v", accepted)
			}
			if len(w.alerts) != 1 {
				t.Fatalf("alerts %d, want 1", len(w.alerts))
			}
			a := w.alerts[0]
			if a.Account != audit.AccountUnverifiedIdentity || a.Expected || a.Rotation.Status != audit.RotationNotApplicable ||
				a.Operator.DeclaredName != "bob" || a.Operator.OSUser != "root" || a.Operator.Reason != unverifiedRequest("apply").Reason || a.Operator.RunID != "01JRUNUNVERIFIED" {
				t.Errorf("alert %+v", a)
			}
			// No key material in the log, the events or the alert.
			ev, _ := json.Marshal(uploadedEvents(w))
			al, _ := json.Marshal(w.alerts)
			for _, s := range []string{w.log.String(), string(ev), string(al)} {
				if strings.Contains(s, "CLIENTKEYcanary") {
					t.Error("the client certificate key leaked")
				}
			}
		})
	}
}

// An alert that cannot reach the cluster is kept and raised by the next run.
func TestAlertSpooledWhenTheClusterIsUnreachable(t *testing.T) {
	w := newGuardWorld(t)
	w.k.srv.Close()
	w.alertErr = identity.ErrClusterUnreachable
	if _, err := identity.StartUnverified(context.Background(), unverifiedRequest("apply"), w.deps()); err != nil {
		t.Fatal(err)
	}
	spooled, err := audit.SpooledAlerts(w.state)
	if err != nil || len(spooled) != 1 || spooled[0].Account != audit.AccountUnverifiedIdentity {
		t.Fatalf("spooled alerts %+v, err %v", spooled, err)
	}
}

func TestUnverifiedAcknowledgementRefused(t *testing.T) {
	w := newGuardWorld(t)
	w.k.srv.Close()
	_, err := identity.StartUnverified(context.Background(), unverifiedRequest("alerts-ack"), w.deps())
	var ex interface{ ExitCode() int }
	if !errors.As(err, &ex) || ex.ExitCode() != 9 {
		t.Fatalf("alerts ack with --unverified-identity: %v, want exit 9", err)
	}
	if w.certs != 0 || len(w.alerts) != 0 {
		t.Error("the refused acknowledgement reached the cluster")
	}
}

// Before the identity provider exists there is nothing to check and no alert.
func TestBootstrapNeedsNoCheckAndRaisesNoAlert(t *testing.T) {
	w := newGuardWorld(t)
	req := unverifiedRequest("apply")
	req.Installed, req.Unverified, req.Reason = false, false, ""
	run, err := identity.StartUnverified(context.Background(), req, w.deps())
	if err != nil {
		t.Fatal(err)
	}
	if w.k.deviceCalls != 0 || len(w.alerts) != 0 {
		t.Errorf("bootstrap: %d device requests, %d alerts", w.k.deviceCalls, len(w.alerts))
	}
	for _, e := range uploadedEvents(w) {
		if e.What.Action == audit.ActionUnverifiedIdentity {
			t.Error("bootstrap wrote a deployer.unverified-identity event")
		}
	}
	if run.Operator.Verified || run.Operator.DeclaredName != "bob" {
		t.Errorf("bootstrap operator %+v", run.Operator)
	}
	if start, _ := run.Run.Start(time.Now()); start.Who.BreakGlass {
		t.Error("a bootstrap run is flagged as break-glass")
	}
}

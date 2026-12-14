// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
)

// MsgUnverifiedRefused is the refusal of --unverified-identity while the
// identity provider works.
const MsgUnverifiedRefused = "--unverified-identity refused: the identity provider is available; run the command without it and sign in"

// DeviceProbe is the identity-provider check of --unverified-identity: a
// device authorization request for the deployer's client.
type DeviceProbe struct {
	Issuer, ClientID string
	HTTP             *http.Client
	// Attempts within Window; Sleep waits between attempts.
	Attempts int
	Window   time.Duration
	Sleep    func(time.Duration)
}

// Healthy reports whether one of the attempts was answered with a device
// code. A server error, a refused or disabled client and an unreachable
// provider all count as failed.
func (p DeviceProbe) Healthy(ctx context.Context) bool {
	attempts := max(p.Attempts, 1)
	pause := p.Window / time.Duration(attempts)
	client := p.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	for i := 0; i < attempts; i++ {
		if i > 0 && p.Sleep != nil {
			p.Sleep(pause)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(p.Issuer, "/")+"/protocol/openid-connect/auth/device",
			strings.NewReader(url.Values{"client_id": {p.ClientID}}.Encode()))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return true
		}
	}
	return false
}

// AlertRaiser raises a BreakGlassAlert in the cluster; ErrClusterUnreachable
// keeps it on the state volume instead.
type AlertRaiser interface {
	Raise(ctx context.Context, a audit.Alert) error
}

// HealthProbe is the identity-provider check; DeviceProbe is the
// production one.
type HealthProbe interface {
	Healthy(ctx context.Context) bool
}

// UnverifiedDeps are what the guard reaches.
type UnverifiedDeps struct {
	Probe HealthProbe
	// Certificate obtains the run's one-hour client certificate over SSH.
	Certificate func(ctx context.Context) (*Credential, error)
	Alerts      AlertRaiser
	// Upload stores audit events in the audit bucket; a failure spools them.
	Upload   func(ctx context.Context, events []audit.Event) error
	StateDir string
	TokenDir string
	Now      func() time.Time
	Log      io.Writer
}

// UnverifiedRequest is a run without a device sign-in.
type UnverifiedRequest struct {
	Operation, Operator, Reason, OSUser, RunID, Lab string
	// Installed is false before the identity provider exists (bootstrap).
	Installed bool
	// Unverified is set when --unverified-identity was given.
	Unverified bool
}

// UnverifiedRun is an accepted run without a verified operator.
type UnverifiedRun struct {
	Operator   Operator
	Run        audit.Run
	Credential *Credential
}

type guardError struct {
	code int
	msg  string
}

func (e *guardError) Error() string { return e.msg }

// ExitCode implements the exit status.
func (e *guardError) ExitCode() int { return e.code }

func (d UnverifiedDeps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d UnverifiedDeps) keep(ctx context.Context, events []audit.Event) error {
	if d.Upload != nil {
		if err := d.Upload(ctx, events); err == nil {
			return nil
		}
	}
	_, err := audit.Spool(d.StateDir, events, d.now())
	return err
}

// StartUnverified decides a run without a device sign-in, before any SSH
// session, cluster request or run lock. In bootstrap nothing is checked and
// no alert is raised. On an installed lab --unverified-identity is refused
// (exit 9, a denied event) while the identity provider answers, and
// accepted otherwise: the only cluster credential is the client
// certificate, every event is flagged, and a deployer/unverified-identity
// alert is raised or spooled. An unverified alerts ack is always refused.
func StartUnverified(ctx context.Context, req UnverifiedRequest, d UnverifiedDeps) (*UnverifiedRun, error) {
	if req.Operation == "alerts-ack" && req.Unverified {
		return nil, &guardError{code: ExitRoleNotSufficient, msg: "alerts ack needs a verified officina-admin; --unverified-identity is refused"}
	}
	op := Operator{Username: req.Operator, Verified: false, OSUser: req.OSUser, DeclaredName: req.Operator}
	run := audit.Run{ID: req.RunID, Operation: req.Operation, Target: req.Lab,
		Operator: audit.Operator{Username: req.Operator, OSUser: req.OSUser, DeclaredName: req.Operator, Reason: req.Reason}}
	if !req.Installed {
		if _, err := Bootstrap(req.Operator, req.OSUser); err != nil {
			return nil, &guardError{code: 2, msg: err.Error()}
		}
		cred, err := d.Certificate(ctx)
		if err != nil {
			return nil, err
		}
		return &UnverifiedRun{Operator: op, Run: run, Credential: cred}, nil
	}
	if !req.Unverified {
		return nil, &ProviderUnavailableError{Cause: errors.New("an installed lab signs its operator in")}
	}
	if req.Operator == "" || req.Reason == "" {
		return nil, &guardError{code: 2, msg: "--unverified-identity requires --operator and --reason"}
	}
	run.UnverifiedIdentity = true
	now := d.now()
	if d.Probe == nil {
		return nil, errors.New("no identity-provider check is configured")
	}
	if d.Probe.Healthy(ctx) {
		if err := d.keep(ctx, []audit.Event{run.UnverifiedIdentityEvent(now, false)}); err != nil {
			return nil, err
		}
		return nil, &guardError{code: ExitRoleNotSufficient, msg: MsgUnverifiedRefused}
	}
	cred, err := d.Certificate(ctx)
	if err != nil {
		return nil, err
	}
	ev := run.UnverifiedIdentityEvent(now, true)
	if err := d.keep(ctx, []audit.Event{ev}); err != nil {
		return nil, err
	}
	a := audit.NewAlert(audit.AccountUnverifiedIdentity, now, false)
	a.AuditEventID = ev.ID
	a.Operator = audit.AlertOperator{DeclaredName: req.Operator, OSUser: req.OSUser, Reason: req.Reason, RunID: req.RunID, Operation: req.Operation}
	if err := d.Alerts.Raise(ctx, a); err != nil {
		if !errors.Is(err, ErrClusterUnreachable) {
			return nil, fmt.Errorf("raise the unverified-identity alert: %w", err)
		}
		if err := audit.SpoolAlert(d.StateDir, a); err != nil {
			return nil, err
		}
	}
	if d.Log != nil {
		_, _ = fmt.Fprintf(d.Log, "run %s accepted with --unverified-identity: the identity-provider check failed; alert %s raised\n", req.RunID, a.ID)
	}
	return &UnverifiedRun{Operator: op, Run: run, Credential: cred}, nil
}

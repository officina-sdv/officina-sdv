// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package keycloakbreakglass is the conformance scenario
// conf.keycloak-break-glass: the identity provider's break-glass account in
// realm master gets a password through officina-bootloader break-glass
// keycloak that works for one login only; every issue and login is audited,
// every login alerted and followed by a rotation; the unverified issue is
// refused while the identity provider works and accepted, audited and
// alerted when its check fails; a login during a collector outage is alerted
// once the collector catches up.
package keycloakbreakglass

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.keycloak-break-glass"

// Check is the registration of conf.keycloak-break-glass.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// ExitRefused is the exit status of a refused unverified issue.
const ExitRefused = 9

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// The documented break-glass commands: verified, and with an unverified
// identity when the identity-provider check fails.
const (
	FormIssue           = "officina-bootloader break-glass keycloak"
	FormIssueUnverified = `officina-bootloader break-glass keycloak --unverified-identity --operator "<your name>" --reason "<why the identity provider cannot be used>"`
)

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormIssue, FormIssueUnverified}

// Unverified are the flags of an issue with --unverified-identity.
type Unverified struct {
	Operator, Reason string
}

// IssueResult is the outcome of one break-glass keycloak command.
type IssueResult struct {
	ExitCode int
	Password string
}

// IssueTrace is the audit trail of one issue.
type IssueTrace struct {
	Event    bool   `json:"event"`
	Source   string `json:"source"`
	Result   string `json:"result"`
	Verified bool   `json:"verified"`
	Reason   string `json:"reason,omitempty"`
	// UnverifiedAlert is a deployer/unverified-identity alert of the run.
	UnverifiedAlert bool `json:"unverifiedAlert"`
}

// LoginTrace is what one login left behind.
type LoginTrace struct {
	Event      bool `json:"event"`
	BreakGlass bool `json:"breakGlass"`
	Alert      bool `json:"alert"`
	Rotated    bool `json:"rotated"`
}

// Source drives the lab.
type Source interface {
	// RunDocumented runs a documented break-glass keycloak command; the
	// password it shows once is read from its terminal.
	confkit.Documented
	Login(ctx context.Context, password string) (bool, error)
	SetClientEnabled(ctx context.Context, enabled bool) error
	IssueTrace(ctx context.Context, since time.Time) (IssueTrace, error)
	LoginTrace(ctx context.Context, since time.Time) (LoginTrace, error)
	// AckUnverifiedAlerts acknowledges the run's deployer/unverified-identity
	// alerts as a verified officina-admin and reports whether they closed.
	AckUnverifiedAlerts(ctx context.Context) (bool, error)
	StopCollector(ctx context.Context) (restore func() error, err error)
	Now() time.Time
}

var newSource = func(_ context.Context, env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, env.RunID)
}

type state struct {
	p       labkit.Problems
	issues  []IssueTrace
	logins  []LoginTrace
	details map[string]any
	docs    confkit.Docs
}

func (s *state) report() checks.Report {
	s.details["issues"], s.details["logins"] = s.issues, s.logins
	s.docs.Into(s.details)
	return s.p.Report(s.details)
}

// issueDocumented runs the documented break-glass keycloak command, the
// unverified form when u is set.
func issueDocumented(ctx context.Context, src Source, u *Unverified) (IssueResult, error) {
	form, in := FormIssue, confkit.DocsInput{User: confkit.UserAdmin}
	if u != nil {
		form = FormIssueUnverified
		in = confkit.DocsInput{Values: map[string]string{"<your name>": u.Operator, "<why the identity provider cannot be used>": u.Reason}}
	}
	res, err := src.RunDocumented(ctx, form, in)
	if err != nil {
		return IssueResult{}, err
	}
	return IssueResult{ExitCode: res.ExitCode, Password: confkit.BreakGlassPassword(append(append([]byte{}, res.Stdout...), res.Stderr...))}, nil
}

// Evaluate runs the scenario and applies the pass rules.
func Evaluate(ctx context.Context, src Source, runID string) (checks.Report, error) {
	s := &state{details: map[string]any{}}
	rep, err := evaluate(ctx, src, runID, s)
	if errors.Is(err, ErrUnavailable) {
		s.p.Addf("%v", err)
		return s.report(), nil
	}
	return rep, err
}

func evaluate(ctx context.Context, src Source, runID string, s *state) (checks.Report, error) {
	issue := func(u *Unverified) (IssueResult, IssueTrace, error) {
		since := src.Now()
		r, err := issueDocumented(ctx, src, u)
		if err != nil {
			return r, IssueTrace{}, err
		}
		tr, err := src.IssueTrace(ctx, since)
		s.issues = append(s.issues, tr)
		return r, tr, err
	}
	login := func(pw, what string, wantAlertOnly bool) error {
		since := src.Now()
		ok, err := src.Login(ctx, pw)
		if err != nil {
			return err
		}
		if !ok {
			s.p.Addf("%s: the issued password was refused", what)
			return nil
		}
		tr, err := src.LoginTrace(ctx, since)
		if err != nil {
			return err
		}
		s.logins = append(s.logins, tr)
		if !tr.Event || !tr.BreakGlass || !tr.Alert || (!wantAlertOnly && !tr.Rotated) {
			s.p.Addf("%s: event %t, flagged break-glass %t, alert %t, rotation %t", what, tr.Event, tr.BreakGlass, tr.Alert, tr.Rotated)
		}
		return nil
	}

	before, _, err := issue(nil)
	if err != nil {
		return checks.Report{}, err
	}
	issued, tr, err := issue(nil)
	if err != nil {
		return checks.Report{}, err
	}
	if issued.ExitCode != 0 || issued.Password == "" || !tr.Event || tr.Source != "deployer" || !tr.Verified {
		s.p.Addf("verified issue: exit %d, audited %t (source %q, verified %t)", issued.ExitCode, tr.Event, tr.Source, tr.Verified)
	} else {
		s.docs.Ran(FormIssue)
	}
	if err := login(issued.Password, "login with the issued password", false); err != nil {
		return checks.Report{}, err
	}
	again, err := src.Login(ctx, issued.Password)
	if err != nil {
		return checks.Report{}, err
	}
	old, err := src.Login(ctx, before.Password)
	if err != nil {
		return checks.Report{}, err
	}
	s.details["issuedRefusedAfterUse"], s.details["previousRefused"] = !again, !old
	if again || old {
		s.p.Addf("after the login: issued value accepted again %t, value from before the issue accepted %t", again, old)
	}

	u := &Unverified{Operator: "conformance-" + runID, Reason: "conformance scenario: identity provider check"}
	refused, tr, err := issue(u)
	if err != nil {
		return checks.Report{}, err
	}
	if refused.ExitCode != ExitRefused || refused.Password != "" || tr.Result != "denied" {
		s.p.Addf("unverified issue with the client enabled: exit %d (want %d), password shown %t, audited %q (want denied)",
			refused.ExitCode, ExitRefused, refused.Password != "", tr.Result)
	}
	if err := src.SetClientEnabled(ctx, false); err != nil {
		return checks.Report{}, err
	}
	accepted, tr, ierr := issue(u)
	if err := src.SetClientEnabled(ctx, true); err != nil {
		return checks.Report{}, fmt.Errorf("enable the officina-bootloader client again: %w", err)
	}
	if ierr != nil {
		return checks.Report{}, ierr
	}
	if accepted.ExitCode != 0 || accepted.Password == "" || tr.Verified || tr.Reason != u.Reason || !tr.UnverifiedAlert {
		s.p.Addf("unverified issue with the client disabled: exit %d, verified %t, reason recorded %t, unverified-identity alert %t",
			accepted.ExitCode, tr.Verified, tr.Reason == u.Reason, tr.UnverifiedAlert)
	} else {
		s.docs.Ran(FormIssueUnverified)
	}
	closed, err := src.AckUnverifiedAlerts(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	s.details["unverifiedAlertsClosed"] = closed
	if !closed {
		s.p.Addf("the deployer/unverified-identity alerts were not closed by a verified acknowledgement")
	}

	last, _, err := issue(nil)
	if err != nil {
		return checks.Report{}, err
	}
	restore, err := src.StopCollector(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	since := src.Now()
	ok, lerr := src.Login(ctx, last.Password)
	if rerr := restore(); rerr != nil {
		return checks.Report{}, fmt.Errorf("start the audit collector again: %w", rerr)
	}
	if lerr != nil {
		return checks.Report{}, lerr
	}
	if !ok {
		s.p.Addf("the login during the collector outage was refused")
		return s.report(), nil
	}
	lt, err := src.LoginTrace(ctx, since)
	if err != nil {
		return checks.Report{}, err
	}
	s.logins = append(s.logins, lt)
	if !lt.Event || !lt.Alert {
		s.p.Addf("the login during the collector outage: event %t, alert %t after the collector caught up", lt.Event, lt.Alert)
	}
	return s.report(), nil
}

// LabSource drives a lab. The break-glass account and its jobs come with
// single sign-on; until then Issue reports ErrUnavailable.
type LabSource struct {
	Lab *confkit.Lab
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

// RunDocumented implements Source: the verified command signs in as an
// administrator; the unverified one needs no sign-in.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	if s.Lab == nil {
		return labkit.DeployerResult{}, needs("a lab to run " + form + " on")
	}
	return s.Lab.RunDocumented(ctx, form, in)
}

// Login implements Source.
func (s *LabSource) Login(context.Context, string) (bool, error) {
	return false, needs("the break-glass user of realm master")
}

// SetClientEnabled implements Source.
func (s *LabSource) SetClientEnabled(context.Context, bool) error {
	return needs("an administration credential for realm officina")
}

// IssueTrace implements Source.
func (s *LabSource) IssueTrace(context.Context, time.Time) (IssueTrace, error) {
	return IssueTrace{}, needs("the deployer's audit events in the audit bucket")
}

// LoginTrace implements Source.
func (s *LabSource) LoginTrace(context.Context, time.Time) (LoginTrace, error) {
	return LoginTrace{}, needs("the forwarded login events of realm master and the break-glass alerts")
}

// AckUnverifiedAlerts implements Source.
func (s *LabSource) AckUnverifiedAlerts(context.Context) (bool, error) {
	return false, needs("officina-bootloader alerts ack")
}

// StopCollector implements Source.
func (s *LabSource) StopCollector(context.Context) (func() error, error) {
	return nil, needs("the audit collector")
}

// Now implements Source.
func (s *LabSource) Now() time.Time { return time.Now() }

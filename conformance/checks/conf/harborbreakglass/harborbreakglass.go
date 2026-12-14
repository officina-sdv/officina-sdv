// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package harborbreakglass is the conformance scenario
// conf.harbor-break-glass: every login with the registry's local admin
// account, from inside the cluster or through the registry API from outside
// as the break-glass guide documents, is audited, alerted and followed by a
// rotation; an earlier password is refused; the local sign-in UI is refused
// from outside; and a login made while the audit collector is down is
// alerted once it catches up.
package harborbreakglass

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.harbor-break-glass"

// Check is the registration of conf.harbor-break-glass.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// DocumentedCommand is the registry API command of the break-glass guide,
// as registered in conformance/docs-commands.yaml; the password is typed at
// its prompt.
const DocumentedCommand = "curl -u admin https://harbor.<zone>/api/v2.0/users/current"

// FormIssue is the documented command that shows a registry admin password
// once.
const FormIssue = "officina-bootloader break-glass harbor"

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormIssue, DocumentedCommand}

// Login paths.
const (
	PathInside      = "inside-cluster"
	PathDocumented  = "documented-api"
	PathCollectorDn = "collector-down"
)

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// Trace is what one login left behind.
type Trace struct {
	AuditEvent bool `json:"auditEvent"`
	Alert      bool `json:"alert"`
	Rotated    bool `json:"rotated"`
}

// Login is one login and its trace.
type Login struct {
	Path     string `json:"path"`
	Accepted bool   `json:"accepted"`
	Trace
}

// Source drives the lab.
type Source interface {
	// RunDocumented runs the documented break-glass command, which shows the
	// password once, and the documented registry API call from outside the
	// cluster, with the password typed at its prompt.
	confkit.Documented
	LoginInside(ctx context.Context, password string) (bool, error)
	UIRefusedOutside(ctx context.Context) (bool, error)
	// TraceSince waits for the audit event, the alert and the rotation of
	// the latest login made after since.
	TraceSince(ctx context.Context, since time.Time) (Trace, error)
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
	return Evaluate(ctx, src)
}

// Evaluate runs the logins and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	docs := &confkit.Docs{}
	logins := []Login{}
	var oldRefused, uiRefused bool
	report := func() checks.Report {
		d := map[string]any{"logins": logins, "oldPasswordRefused": oldRefused, "uiRefusedOutside": uiRefused}
		docs.Into(d)
		return p.Report(d)
	}
	stop := func(err error) (checks.Report, error) {
		if errors.Is(err, ErrUnavailable) {
			p.Addf("%v", err)
			return report(), nil
		}
		return checks.Report{}, err
	}
	var errNoPassword = errors.New("no password")
	issue := func() (string, error) {
		res, err := src.RunDocumented(ctx, FormIssue, confkit.DocsInput{User: confkit.UserAdmin})
		if err != nil {
			return "", err
		}
		pw := confkit.BreakGlassPassword(append(append([]byte{}, res.Stdout...), res.Stderr...))
		if res.ExitCode != 0 || pw == "" {
			p.Addf("%s exited %d without showing a password", FormIssue, res.ExitCode)
			return "", errNoPassword
		}
		docs.Ran(FormIssue)
		return pw, nil
	}
	apiLogin := func(pw string) (bool, error) {
		res, err := src.RunDocumented(ctx, DocumentedCommand, confkit.DocsInput{Stdin: pw + "\n"})
		if err != nil {
			return false, err
		}
		return res.ExitCode == 0 && strings.Contains(string(res.Stdout), `"username":"admin"`), nil
	}
	login := func(path string, do func(string) (bool, error), password string) error {
		since := src.Now()
		ok, err := do(password)
		if err != nil {
			return err
		}
		l := Login{Path: path, Accepted: ok}
		if ok {
			if l.Trace, err = src.TraceSince(ctx, since); err != nil {
				return err
			}
		}
		logins = append(logins, l)
		if !l.Accepted || !l.AuditEvent || !l.Alert || !l.Rotated {
			p.Addf("login %s: accepted %t, audit event %t, alert %t, rotation %t", path, l.Accepted, l.AuditEvent, l.Alert, l.Rotated)
		}
		return nil
	}
	inside := func(pw string) (bool, error) { return src.LoginInside(ctx, pw) }
	documented := func(pw string) (bool, error) {
		ok, err := apiLogin(pw)
		if ok {
			docs.Ran(DocumentedCommand)
		}
		return ok, err
	}
	stopIssue := func(err error) (checks.Report, error) {
		if errors.Is(err, errNoPassword) {
			return report(), nil
		}
		return stop(err)
	}

	first, err := issue()
	if err != nil {
		return stopIssue(err)
	}
	if err := login(PathInside, inside, first); err != nil {
		return stop(err)
	}
	second, err := issue()
	if err != nil {
		return stopIssue(err)
	}
	if err := login(PathDocumented, documented, second); err != nil {
		return stop(err)
	}
	accepted, err := apiLogin(first)
	if err != nil {
		return stop(err)
	}
	if oldRefused = !accepted; !oldRefused {
		p.Addf("the earlier issued password was accepted again")
	}
	if uiRefused, err = src.UIRefusedOutside(ctx); err != nil {
		return stop(err)
	}
	if !uiRefused {
		p.Addf("the local sign-in UI is reachable from outside the cluster")
	}

	third, err := issue()
	if err != nil {
		return stopIssue(err)
	}
	restore, err := src.StopCollector(ctx)
	if err != nil {
		return stop(err)
	}
	since := src.Now()
	ok, lerr := src.LoginInside(ctx, third)
	if rerr := restore(); rerr != nil {
		return checks.Report{}, fmt.Errorf("start the audit collector again: %w", rerr)
	}
	if lerr != nil {
		return stop(lerr)
	}
	l := Login{Path: PathCollectorDn, Accepted: ok}
	if ok {
		if l.Trace, err = src.TraceSince(ctx, since); err != nil {
			return stop(err)
		}
	}
	logins = append(logins, l)
	if !l.Accepted || !l.AuditEvent || !l.Alert {
		p.Addf("the login during the collector outage: accepted %t, audit event %t, alert %t after the collector caught up", l.Accepted, l.AuditEvent, l.Alert)
	}
	return report(), nil
}

// LabSource drives a lab. The break-glass command and the registry's audit
// forwarding come with single sign-on; until then Issue reports
// ErrUnavailable.
type LabSource struct {
	Lab *confkit.Lab
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

// RunDocumented implements Source: the break-glass command signs in as an
// administrator; the registry API call needs no sign-in.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	if s.Lab == nil {
		return labkit.DeployerResult{}, needs("a lab to run " + form + " on")
	}
	return s.Lab.RunDocumented(ctx, form, in)
}

// LoginInside implements Source.
func (s *LabSource) LoginInside(context.Context, string) (bool, error) {
	return false, needs("a probe pod for the registry API inside the cluster")
}

// UIRefusedOutside implements Source.
func (s *LabSource) UIRefusedOutside(context.Context) (bool, error) {
	return false, needs("the gateway rules for the registry's local sign-in")
}

// TraceSince implements Source.
func (s *LabSource) TraceSince(context.Context, time.Time) (Trace, error) {
	return Trace{}, needs("the forwarded registry audit log and the break-glass alerts")
}

// StopCollector implements Source.
func (s *LabSource) StopCollector(context.Context) (func() error, error) {
	return nil, needs("the audit collector")
}

// Now implements Source.
func (s *LabSource) Now() time.Time { return time.Now() }

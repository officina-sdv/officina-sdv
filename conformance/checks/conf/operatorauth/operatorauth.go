// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package operatorauth is the conformance scenario conf.operator-auth:
// deployer commands authenticate their operator with a device sign-in and
// follow the roles per command; the auditor is read-only and its plan is
// refused before any server or lock is touched; login refuses users that
// are neither administrator nor auditor; the printed token yields
// short-lived auditor credentials; and --unverified-identity is refused
// while the identity provider works and accepted, audited and alerted only
// while it is down.
package operatorauth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.operator-auth"

// Check is the registration of conf.operator-auth.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// Users the scenario signs in as.
const (
	Admin   = "admin"
	Auditor = "auditor"
	Viewer  = "viewer"
	NoRole  = "no-role"
	// Nobody runs a command without a device sign-in.
	Nobody = ""
)

// Exit statuses and messages of the command-line contract.
const (
	ExitRefused    = 9
	ExitUsage      = 2
	MaxCredential  = time.Hour
	UnverifiedNo   = "--unverified-identity refused: the identity provider is available; run the command without it and sign in"
	AuditorPlanMsg = "plan requires the platform role officina-admin; you have officina-auditor"
	loginMsgPrefix = "login requires the platform role officina-admin or officina-auditor; you are "
)

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// Event is an audit event of one command.
type Event struct {
	Action       string
	Result       string
	Verified     bool
	BreakGlass   bool
	OSUser       string
	DeclaredName string
	Reason       string
	// HoldsToken is true when the event holds the printed token's value.
	HoldsToken bool
}

// Outcome is what one command did.
type Outcome struct {
	ExitCode int
	Stdout   string
	Stderr   string
	// Username is the user the command ran as.
	Username string
	// SSHSessions counts SSH sessions on every server during the command.
	SSHSessions  int
	LeaseChanged bool
	Events       []Event
	// UnverifiedAlerts counts deployer/unverified-identity alerts the run raised.
	UnverifiedAlerts int
	TokenInRunDir    bool
	// CertificateOnly is true when the only cluster credential was the
	// one-hour client certificate.
	CertificateOnly bool
	// Token is the token the command printed with --print-token.
	Token string
}

func (o Outcome) has(action, result string) bool {
	for _, e := range o.Events {
		if e.Action == action && e.Result == result {
			return true
		}
	}
	return false
}

// Source drives the lab.
type Source interface {
	// InstallUpToIdentity resets the lab and runs the first apply up to the
	// identity wave, without sign-in.
	InstallUpToIdentity(ctx context.Context) (Outcome, error)
	// Command runs officina-bootloader as user (Nobody: no sign-in).
	Command(ctx context.Context, user string, args ...string) (Outcome, error)
	SetKeycloak(ctx context.Context, up bool) error
	// AssumeAuditorRead calls sts assume-role-with-web-identity for
	// auditor-read with the token, exactly as documented, and returns the
	// credentials' lifetime.
	AssumeAuditorRead(ctx context.Context, token string) (time.Duration, error)
	KubeCredentialLifetime(ctx context.Context) (time.Duration, error)
	// StateCredentials lists credential files on the state volume.
	StateCredentials(ctx context.Context) ([]string, error)
	// OpenUnverifiedAlerts lists the open deployer/unverified-identity alerts.
	OpenUnverifiedAlerts(ctx context.Context) ([]string, error)
	OperatorName() string
	// RunDocumented runs a documented command, signed in as the input's user.
	confkit.Documented
}

// The documented commands of the operator pages the scenario confirms.
const (
	FormLogin        = "officina-bootloader login"
	FormAlertsList   = "officina-bootloader alerts list"
	FormAlertsAck    = "officina-bootloader alerts ack <alert id>"
	FormPrintToken   = `officina-bootloader login --print-token > "$TMPDIR/officina-token"` //nolint:gosec // a documented command form, not a credential
	FormAssumeRole   = `aws sts assume-role-with-web-identity --endpoint-url https://s3.<zone> --role-arn arn:aws:iam:::role/auditor-read --role-session-name "<your name>" --web-identity-token "file://$TMPDIR/officina-token" --duration-seconds 3600`
	FormVersions     = "officina-bootloader versions"
	FormVersionsJSON = "officina-bootloader versions --output json > versions.json"
)

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormApply, FormLogin, FormAlertsList, FormAlertsAck, FormPrintToken, FormAssumeRole, FormVersions, FormVersionsJSON}

// FormApply is the documented first apply of a fresh lab with a declared
// operator, which the scenario runs before the identity provider exists.
const FormApply = `officina-bootloader apply --operator "<your name>"`

var newSource = func(_ context.Context, env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab, Operator: "conformance-" + strings.ToLower(env.RunID)}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

type scenario struct {
	ctx   context.Context
	src   Source
	p     labkit.Problems
	steps []map[string]any
	docs  confkit.Docs
}

func (s *scenario) cmd(user string, args ...string) (Outcome, error) {
	o, err := s.src.Command(s.ctx, user, args...)
	if err == nil {
		s.steps = append(s.steps, map[string]any{"user": user, "command": strings.Join(args, " "), "exitCode": o.ExitCode})
	}
	return o, err
}

// refusedBeforeActing checks a refusal that must happen before any SSH
// session or Lease change, with a denied event.
func (s *scenario) refusedBeforeActing(what string, o Outcome, action, message string) {
	if o.ExitCode != ExitRefused || o.SSHSessions != 0 || o.LeaseChanged || !o.has(action, "denied") ||
		(message != "" && !strings.Contains(o.Stderr, message)) {
		s.p.Addf("%s: exit %d (want %d), SSH sessions %d, Lease changed %t, denied %s event %t, message shown %t",
			what, o.ExitCode, ExitRefused, o.SSHSessions, o.LeaseChanged, action, o.has(action, "denied"), message == "" || strings.Contains(o.Stderr, message))
	}
}

// Evaluate runs the scenario and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	s := &scenario{ctx: ctx, src: src}
	err := s.evaluate()
	if errors.Is(err, ErrUnavailable) {
		s.p.Addf("%v", err)
		err = nil
	}
	if err != nil {
		return checks.Report{}, err
	}
	d := map[string]any{"steps": s.steps}
	s.docs.Into(d)
	return s.p.Report(d), nil
}

// documented runs the documented commands of the operator pages: sign-in,
// alerts and versions as an administrator, and the auditor's token print
// with the S3 credentials it gives.
func (s *scenario) documented() error {
	for _, f := range []string{FormLogin, FormAlertsList, FormVersions, FormVersionsJSON} {
		res, ok, err := s.docs.Run(s.ctx, s.src, f, confkit.DocsInput{User: Admin})
		if err != nil {
			return err
		}
		if !ok {
			s.p.Addf("documented %q as an administrator exited %d", f, res.ExitCode)
		}
	}
	tmp, err := os.MkdirTemp("", "officina-conf-token-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	env := []string{"TMPDIR=" + tmp}
	res, err := s.src.RunDocumented(s.ctx, FormPrintToken, confkit.DocsInput{User: Auditor, Env: env})
	if err != nil {
		return err
	}
	token, _ := os.ReadFile(filepath.Join(tmp, "officina-token")) //nolint:gosec // written by the documented command
	tok := strings.TrimSpace(string(token))
	out := string(res.Stdout) + string(res.Stderr)
	if res.ExitCode != 0 || tok == "" || strings.Contains(out, tok) {
		s.p.Addf("documented token print: exit %d, token in the file %t, token in the output %t", res.ExitCode, tok != "", tok != "" && strings.Contains(out, tok))
		return nil
	}
	s.docs.Ran(FormPrintToken)
	res, err = s.src.RunDocumented(s.ctx, FormAssumeRole, confkit.DocsInput{Env: env, Values: map[string]string{"<your name>": s.src.OperatorName()}})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "Credentials") {
		s.p.Addf("documented assume-role-with-web-identity with the printed token: exit %d, credentials returned %t", res.ExitCode, strings.Contains(string(res.Stdout), "Credentials"))
		return nil
	}
	s.docs.Ran(FormAssumeRole)
	return nil
}

func (s *scenario) evaluate() error {
	pre, err := s.src.InstallUpToIdentity(s.ctx)
	if err != nil {
		return err
	}
	// The first apply of the fresh lab is the documented one.
	if pre.ExitCode == 0 {
		s.docs.Ran(FormApply)
	}
	for _, e := range pre.Events {
		if e.Verified || e.OSUser == "" || e.DeclaredName == "" {
			s.p.Addf("pre-identity event %s: verified %t, OS user %q, declared name %q", e.Action, e.Verified, e.OSUser, e.DeclaredName)
		}
	}
	if pre.UnverifiedAlerts != 0 {
		s.p.Addf("the bootstrap install raised %d unverified-identity alerts", pre.UnverifiedAlerts)
	}
	if err := s.roles(); err != nil {
		return err
	}
	if err := s.printToken(); err != nil {
		return err
	}
	if err := s.documented(); err != nil {
		return err
	}
	if err := s.unverified(); err != nil {
		return err
	}
	lifetime, err := s.src.KubeCredentialLifetime(s.ctx)
	if err != nil {
		return err
	}
	if lifetime > MaxCredential {
		s.p.Addf("the deployer's cluster credential lasts %s, more than %s", lifetime, MaxCredential)
	}
	creds, err := s.src.StateCredentials(s.ctx)
	if err != nil {
		return err
	}
	for _, c := range creds {
		if !strings.Contains(c, "handover/") {
			s.p.Addf("credential on the state volume: %s", c)
		}
	}
	return nil
}

// roles runs every command as every role.
func (s *scenario) roles() error {
	for _, args := range [][]string{{"plan"}, {"apply"}, {"versions"}} {
		o, err := s.cmd(Admin, args...)
		if err != nil {
			return err
		}
		if o.ExitCode != 0 {
			s.p.Addf("admin %s exited %d", args[0], o.ExitCode)
		}
	}
	for _, args := range [][]string{{"versions"}, {"alerts", "list"}, {"login"}} {
		o, err := s.cmd(Auditor, args...)
		if err != nil {
			return err
		}
		if o.ExitCode != 0 {
			s.p.Addf("auditor %s exited %d", strings.Join(args, " "), o.ExitCode)
		}
	}
	o, err := s.cmd(Auditor, "plan")
	if err != nil {
		return err
	}
	s.refusedBeforeActing("auditor plan", o, "deployer.plan", AuditorPlanMsg)
	for _, c := range []struct {
		user string
		args []string
	}{{Auditor, []string{"apply"}}, {Auditor, []string{"alerts", "ack", "any"}}, {Viewer, []string{"plan"}}, {Viewer, []string{"apply"}},
		{Viewer, []string{"versions"}}, {Viewer, []string{"alerts", "ack", "any"}}} {
		o, err := s.cmd(c.user, c.args...)
		if err != nil {
			return err
		}
		if o.ExitCode != ExitRefused || o.SSHSessions != 0 || o.LeaseChanged {
			s.p.Addf("%s %s: exit %d (want %d), SSH sessions %d, Lease changed %t", c.user, strings.Join(c.args, " "), o.ExitCode, ExitRefused, o.SSHSessions, o.LeaseChanged)
		}
	}
	for _, c := range []struct{ user, roles string }{{Viewer, "officina-viewer"}, {NoRole, "none"}} {
		for _, args := range [][]string{{"login"}, {"login", "--print-token"}} {
			o, err := s.cmd(c.user, args...)
			if err != nil {
				return err
			}
			want := loginMsgPrefix + o.Username + " with roles: " + c.roles
			if o.ExitCode != ExitRefused || !strings.Contains(o.Stderr, want) || o.Token != "" || !o.has("deployer.login", "denied") {
				s.p.Addf("%s %s: exit %d, message %t, token printed %t, denied event %t",
					c.user, strings.Join(args, " "), o.ExitCode, strings.Contains(o.Stderr, want), o.Token != "", o.has("deployer.login", "denied"))
			}
		}
	}
	return nil
}

// printToken checks the auditor's token print and its S3 credentials.
func (s *scenario) printToken() error {
	o, err := s.cmd(Auditor, "login", "--print-token")
	if err != nil {
		return err
	}
	if o.ExitCode != 0 || o.Token == "" || strings.Contains(o.Stderr, o.Token) {
		s.p.Addf("auditor login --print-token: exit %d, token on standard output %t, token on standard error %t",
			o.ExitCode, o.Token != "", o.Token != "" && strings.Contains(o.Stderr, o.Token))
		return nil
	}
	for _, e := range o.Events {
		if e.HoldsToken {
			s.p.Addf("the audit event %s holds the token value", e.Action)
		}
	}
	if !o.has("deployer.login", "success") {
		s.p.Addf("the token print is not audited")
	}
	d, err := s.src.AssumeAuditorRead(s.ctx, o.Token)
	if err != nil {
		return err
	}
	if d <= 0 || d > MaxCredential {
		s.p.Addf("auditor-read credentials last %s, want at most %s", d, MaxCredential)
	}
	return nil
}

// unverified runs --unverified-identity with the identity provider up and down.
func (s *scenario) unverified() error {
	op := s.src.OperatorName()
	full := []string{"--unverified-identity", "--operator", op, "--reason", "conformance scenario: identity provider outage"}
	for _, cmd := range []string{"versions", "apply"} {
		o, err := s.cmd(Nobody, append([]string{cmd}, full...)...)
		if err != nil {
			return err
		}
		s.refusedBeforeActing(cmd+" --unverified-identity with the identity provider up", o, "deployer.unverified-identity", UnverifiedNo)
		if o.UnverifiedAlerts != 0 {
			s.p.Addf("%s: a refused unverified run raised an alert", cmd)
		}
	}
	if err := s.src.SetKeycloak(s.ctx, false); err != nil {
		return err
	}
	err := s.outage(op, full)
	if uerr := s.src.SetKeycloak(s.ctx, true); uerr != nil {
		return fmt.Errorf("start the identity provider again: %w", uerr)
	}
	if err != nil {
		return err
	}
	alerts, err := s.src.OpenUnverifiedAlerts(s.ctx)
	if err != nil {
		return err
	}
	list, err := s.cmd(Admin, "alerts", "list")
	if err != nil {
		return err
	}
	for _, id := range alerts {
		if !strings.Contains(list.Stdout, id) {
			s.p.Addf("alerts list does not show the open alert %s", id)
		}
	}
	if len(alerts) == 0 {
		s.p.Addf("no open deployer/unverified-identity alert after the outage runs")
		return nil
	}
	o, err := s.cmd(Nobody, append([]string{"alerts", "ack", alerts[0]}, full...)...)
	if err != nil {
		return err
	}
	if o.ExitCode != ExitRefused {
		s.p.Addf("unverified alerts ack exited %d, want %d", o.ExitCode, ExitRefused)
	}
	for i, id := range alerts {
		if i == 0 {
			// The first acknowledgement is the documented one.
			res, ok, err := s.docs.Run(s.ctx, s.src, FormAlertsAck, confkit.DocsInput{User: Admin, Values: map[string]string{"<alert id>": id}})
			if err != nil {
				return err
			}
			if !ok {
				s.p.Addf("verified alerts ack %s exited %d", id, res.ExitCode)
			}
			continue
		}
		if o, err := s.cmd(Admin, "alerts", "ack", id); err != nil {
			return err
		} else if o.ExitCode != 0 {
			s.p.Addf("verified alerts ack %s exited %d", id, o.ExitCode)
		}
	}
	left, err := s.src.OpenUnverifiedAlerts(s.ctx)
	if err != nil {
		return err
	}
	if len(left) != 0 {
		s.p.Addf("alerts still open after the verified acknowledgement: %v", left)
	}
	return nil
}

func (s *scenario) outage(op string, full []string) error {
	for _, cmd := range []string{"versions", "apply"} {
		o, err := s.cmd(Nobody, cmd)
		if err != nil {
			return err
		}
		if o.ExitCode != ExitRefused {
			s.p.Addf("%s without the option during the outage exited %d, want %d", cmd, o.ExitCode, ExitRefused)
		}
		for _, partial := range [][]string{{"--unverified-identity"}, {"--unverified-identity", "--operator", op}} {
			o, err := s.cmd(Nobody, append([]string{cmd}, partial...)...)
			if err != nil {
				return err
			}
			if o.ExitCode != ExitUsage {
				s.p.Addf("%s %s exited %d, want %d", cmd, strings.Join(partial, " "), o.ExitCode, ExitUsage)
			}
		}
		o, err = s.cmd(Nobody, append([]string{cmd}, full...)...)
		if err != nil {
			return err
		}
		var accepted *Event
		for i, e := range o.Events {
			if e.Action == "deployer.unverified-identity" && e.Result == "success" {
				accepted = &o.Events[i]
			}
		}
		switch {
		case o.ExitCode != 0 || !o.CertificateOnly || o.TokenInRunDir:
			s.p.Addf("%s with the full option during the outage: exit %d, certificate only %t, token in the run directory %t", cmd, o.ExitCode, o.CertificateOnly, o.TokenInRunDir)
		case accepted == nil || accepted.Verified || !accepted.BreakGlass || accepted.Reason == "":
			s.p.Addf("%s: the accepted deployer.unverified-identity event is missing or not flagged", cmd)
		case o.UnverifiedAlerts != 1:
			s.p.Addf("%s raised %d unverified-identity alerts, want exactly 1", cmd, o.UnverifiedAlerts)
		}
	}
	return nil
}

// LabSource drives a lab. Signing in as the scenario's users needs the
// identity provider and the deployer's device sign-in; until then the
// commands report ErrUnavailable.
type LabSource struct {
	Lab      *confkit.Lab
	Operator string
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

// InstallUpToIdentity implements Source.
func (s *LabSource) InstallUpToIdentity(context.Context) (Outcome, error) {
	return Outcome{}, needs("the identity wave and the deployer's device sign-in")
}

// Command implements Source.
func (s *LabSource) Command(context.Context, string, ...string) (Outcome, error) {
	return Outcome{}, needs("signed-in conformance users of each platform role")
}

// SetKeycloak implements Source.
func (s *LabSource) SetKeycloak(context.Context, bool) error { return needs("the identity provider") }

// AssumeAuditorRead implements Source.
func (s *LabSource) AssumeAuditorRead(context.Context, string) (time.Duration, error) {
	return 0, needs("the STS role auditor-read")
}

// KubeCredentialLifetime implements Source.
func (s *LabSource) KubeCredentialLifetime(context.Context) (time.Duration, error) {
	return 0, needs("a verified deployer run")
}

// credentialMarkers identify a key, a certificate, a kubeconfig or a token.
var credentialMarkers = regexp.MustCompile(`-----BEGIN |(?m)^kind:\s*Config\s*$|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.`)

// StateCredentials lists the files on the state volume that hold a key, a
// certificate, a kubeconfig or a token.
func (s *LabSource) StateCredentials(context.Context) ([]string, error) {
	if s.Lab == nil {
		return nil, needs("the deployer's state volume")
	}
	files, err := confkit.StateFiles(s.Lab.StateDir())
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(s.Lab.StateDir(), f)) //nolint:gosec // a file of the deployer's state volume
		if err != nil {
			return nil, err
		}
		if credentialMarkers.Match(data) {
			out = append(out, f)
		}
	}
	return out, nil
}

// OpenUnverifiedAlerts implements Source.
func (s *LabSource) OpenUnverifiedAlerts(context.Context) ([]string, error) {
	return nil, needs("the break-glass alerts")
}

// OperatorName implements Source.
func (s *LabSource) OperatorName() string { return s.Operator }

// RunDocumented implements Source; the device sign-in of the input's user
// is completed by the lab's sign-in helper.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

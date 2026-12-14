// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/faults"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// session is one command run once its configuration, operator and cluster
// are known.
type session struct {
	d        deps
	g        *globals
	self     buildinfo.Identity
	cfg      *config.Config
	cfgHash  string
	runID    string
	kube     kubernetes.Interface // nil on a fresh lab
	operator planner.Operator
	run      audit.Run
	events   []audit.Event
	// signingKey is the platform signing public key once stage 3 has it,
	// for the run's evidence record header.
	signingKey string
	// evidence is where this run's evidence record went, once handled.
	evidence *evidenceDoc
	// unverifiedAccepted is set once the unverified-identity guard accepted
	// the run; its operator is then the declared one.
	unverifiedAccepted bool
	// faults are the fault points of a test lab.
	faults *faults.Points
	// registryReader is the file in the run directory with the run's
	// read-only registry account, once stage 3 has created it.
	registryReader string
}

// fresh reports whether the lab has no cluster yet.
func (s *session) fresh() bool { return s.kube == nil }

func (s *session) addresses() []string {
	out := make([]string, 0, len(s.cfg.Servers))
	for _, srv := range s.cfg.Servers {
		out = append(out, srv.Address)
	}
	return out
}

// startSession loads the configuration and checks the secret files (exit 2),
// establishes the operator (exit 9 when refused) and finds the cluster.
// Nothing is written on a server or in the cluster.
func startSession(ctx context.Context, d deps, g *globals, self buildinfo.Identity, operation string) (*session, error) {
	s := &session{d: d, g: g, self: self, runID: audit.NewID(d.now())}
	if err := s.loadConfig(); err != nil {
		return nil, err
	}
	s.run = audit.Run{ID: s.runID, Operation: operation, Target: s.cfg.Lab.Name, UnverifiedIdentity: g.unverifiedIdentity}
	getenv := d.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	s.faults = faultPoints(s.cfg, getenv, d.stderr)
	if err := wire(&s.d, s.cfg, s.runID); err != nil {
		return nil, &exitError{code: exitConfig, name: "invalid-configuration", msg: err.Error()}
	}
	// The operator's token leaves the run directory when the command ends.
	g.atExit(s.d.operatorToken.close)

	// --unverified-identity is decided by the guard before any other server
	// or cluster access: refused while the identity provider answers,
	// otherwise accepted with the client certificate as the only cluster
	// credential, its event written and its alert raised (or spooled).
	if g.unverifiedIdentity {
		if err := s.startUnverified(ctx); err != nil {
			return nil, err
		}
	}

	kube, err := s.d.kube(ctx)
	switch {
	case errors.Is(err, errNoCluster):
	case err != nil:
		return nil, &exitError{code: exitEnvironment, name: "cluster-unreachable", msg: "cluster: " + err.Error()}
	default:
		s.kube = kube
	}
	if err := s.establishOperator(ctx); err != nil {
		return nil, err
	}
	// The role check runs before the run lock and before anything is
	// written on a server or in the cluster.
	if err := identity.Gate(ctx, s.roles(), s.run, s.d.now(), func(ev audit.Event) error {
		s.events = append(s.events, ev)
		return nil
	}); err != nil {
		s.spoolEvents()
		return nil, &exitError{code: exitNotAuthorised, name: "role-not-sufficient", msg: err.Error()}
	}
	return s, nil
}

// healthFunc adapts a function to the guard's identity-provider check.
type healthFunc func(context.Context) bool

func (f healthFunc) Healthy(ctx context.Context) bool { return f(ctx) }

// clusterAlerts raises the guard's alert in the cluster reached with the
// run's client certificate; an unreachable cluster spools it.
type clusterAlerts struct {
	kube func(context.Context) (kubernetes.Interface, error)
}

func (c clusterAlerts) Raise(ctx context.Context, a audit.Alert) error {
	kube, err := c.kube(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", identity.ErrClusterUnreachable, err)
	}
	if err := (audit.Alerts{Kube: kube}).Raise(ctx, a); err != nil {
		return fmt.Errorf("%w: %w", identity.ErrClusterUnreachable, err)
	}
	return nil
}

// startUnverified runs the unverified-identity guard for this run. Its
// event is spooled on the state volume and uploaded with the run's own
// events.
func (s *session) startUnverified(ctx context.Context) error {
	healthy := s.d.identityHealthy
	if healthy == nil {
		healthy = func(ctx context.Context) bool {
			_, err := s.d.signIn(ctx)
			return !errors.Is(err, errIdentityUnavailable)
		}
	}
	installed := s.d.installed != nil && s.d.installed()
	ur, err := identity.StartUnverified(ctx, identity.UnverifiedRequest{
		Operation: s.run.Operation, Operator: strings.TrimSpace(s.g.operator), Reason: strings.TrimSpace(s.g.reason),
		OSUser: osUser(), RunID: s.runID, Lab: s.cfg.Lab.Name, Installed: installed, Unverified: true,
	}, identity.UnverifiedDeps{
		Probe:       healthFunc(healthy),
		Certificate: s.d.certificate,
		Alerts:      clusterAlerts{kube: s.d.kube},
		StateDir:    s.d.stateDir,
		TokenDir:    filepath.Join(runRoot, s.runID),
		Now:         s.d.now,
		Log:         s.d.stderr,
	})
	if err != nil {
		var c interface{ ExitCode() int }
		switch {
		case errors.As(err, &c) && c.ExitCode() == exitNotAuthorised:
			return &exitError{code: exitNotAuthorised, name: "unverified-identity-refused", msg: err.Error()}
		case errors.As(err, &c) && c.ExitCode() == exitConfig:
			return &exitError{code: exitConfig, name: "invalid-flags", msg: err.Error()}
		default:
			return &exitError{code: exitEnvironment, name: "cluster-unreachable", msg: "unverified run: " + err.Error()}
		}
	}
	s.operator = ur.Operator
	s.run.Operator = ur.Run.Operator
	s.run.UnverifiedIdentity = ur.Run.UnverifiedIdentity
	s.unverifiedAccepted = true
	return nil
}

// roles is the run's role checker: the verified operator's platform roles,
// or no check while the operator is unverified (before the identity
// provider exists, or accepted with --unverified-identity during an
// outage).
func (s *session) roles() identity.RoleChecker {
	if s.operator.Verified {
		return identity.OperatorRoles{Operator: s.operator}
	}
	return identity.UnverifiedRoles{}
}

func (s *session) loadConfig() error {
	path := filepath.Join(s.d.fsRoot, s.g.config)
	data, err := os.ReadFile(path) //nolint:gosec // the operator's own --config flag
	if err != nil {
		reason := "cannot be read"
		if errors.Is(err, os.ErrNotExist) {
			reason = "does not exist"
		}
		return &exitError{code: exitConfig, name: "invalid-configuration", msg: "configuration file " + s.g.config + " " + reason}
	}
	cfg, err := config.Load(data, config.Defaults{GitRevision: buildinfo.Baked().VCSRevision})
	if err != nil {
		return &exitError{code: exitConfig, name: "invalid-configuration", msg: err.Error()}
	}
	if _, err := config.CheckSecretFiles(cfg, s.d.fsRoot); err != nil {
		return &exitError{code: exitConfig, name: "invalid-secret-file", msg: err.Error()}
	}
	sum := sha256.Sum256(data)
	s.cfg, s.cfgHash = cfg, "sha256:"+hex.EncodeToString(sum[:])
	return nil
}

func unverifiedOperator(g *globals) planner.Operator {
	op, err := identity.Bootstrap(g.operator, osUser())
	if err != nil {
		return planner.Operator{Username: g.operator, DeclaredName: g.operator}
	}
	return op
}

// establishOperator decides who the run is attributed to.
func (s *session) establishOperator(ctx context.Context) error {
	needDeclared := func() error {
		if s.g.operator == "" {
			return &exitError{code: exitConfig, name: "invalid-flags",
				msg: "--operator is required while the operator identity is unverified"}
		}
		s.operator = unverifiedOperator(s.g)
		return nil
	}
	switch {
	case s.unverifiedAccepted:
		// The guard accepted the run and set its operator; its event and
		// alert are written.
		return nil
	case s.fresh():
		if err := needDeclared(); err != nil {
			return err
		}
	default:
		op, err := s.d.signIn(ctx)
		switch {
		case err == nil:
			s.operator = op
		case errors.Is(err, errNoIdentityProvider):
			if err := needDeclared(); err != nil {
				return err
			}
		case errors.Is(err, errIdentityUnavailable):
			return &exitError{code: exitNotAuthorised, name: "not-authenticated",
				msg: "sign-in failed: " + err.Error() + "; during an outage of the identity provider use --unverified-identity with --operator and --reason"}
		default:
			return &exitError{code: exitNotAuthorised, name: "not-authenticated", msg: "sign-in failed: " + err.Error()}
		}
	}
	s.run.Operator = auditOperator(s.operator, s.g.reason)
	return nil
}

func auditOperator(op planner.Operator, reason string) audit.Operator {
	return audit.Operator{
		Username:     op.Username,
		Verified:     op.Verified,
		OSUser:       op.OSUser,
		DeclaredName: op.DeclaredName,
		Reason:       strings.TrimSpace(reason),
	}
}

// runLockRenewInterval is how often a command renews the run Lease; a
// variable only so that tests need not wait for it.
var runLockRenewInterval = stages.DefaultRenewInterval

// credentialCheckInterval is how often a command under the run lock looks
// whether the run's certificate is due for renewal.
const credentialCheckInterval = 30 * time.Second

// refreshKube replaces the session's client with the one of the run's
// current certificate. A fresh lab keeps none, and a certificate that cannot
// be renewed right now keeps the client the session has.
func (s *session) refreshKube(ctx context.Context) {
	if s.kube == nil || s.d.kube == nil {
		return
	}
	if kube, err := s.d.kube(ctx); err == nil && kube != nil {
		s.kube = kube
	}
}

// keepingCertificateFresh runs step while the run's cluster certificate is
// renewed before it ends, whatever step does: a stage may wait, or run
// another program, for longer than the certificate has left without asking
// for the cluster itself. The clients and programs of the run read the
// certificate from the run's files, which a renewal replaces.
func (s *session) keepingCertificateFresh(ctx context.Context, step func(context.Context) error) error {
	c := s.d.cluster
	if c == nil {
		return step(ctx)
	}
	freshCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.keepFresh(freshCtx, credentialCheckInterval)
	}()
	defer func() {
		stop()
		<-done
	}()
	return step(ctx)
}

// withLock runs step under the run lock, with the start and end audit events
// of the run around it. The events are kept on the state volume.
func (s *session) withLock(ctx context.Context, step func(context.Context) error) error {
	start, err := s.run.Start(s.d.now())
	if err != nil {
		return &exitError{code: exitInternal, name: "internal", msg: err.Error()}
	}
	s.events = append([]audit.Event{start}, s.events...)
	opts := stages.RunLockOptions{
		StateDir:      s.d.stateDir,
		Operation:     s.run.Operation,
		Holder:        s.runID,
		Roles:         s.roles(),
		Transport:     s.d.transport,
		Kube:          s.kube,
		TofuStages:    planner.TofuStages,
		RenewInterval: runLockRenewInterval,
		Now:           s.d.now,
		Audit: func(action string, details map[string]string) {
			d := make(map[string]any, len(details))
			for k, v := range details {
				d[k] = v
			}
			s.events = append(s.events, s.run.Action(s.d.now(), action, audit.ResultSuccess, d))
		},
	}
	// The run may outlast its one-hour certificate: the Lease is renewed and
	// released with the cluster as the run reaches it at that moment.
	if s.kube != nil && s.d.kube != nil {
		opts.Cluster = s.d.kube
	}
	err = s.keepingCertificateFresh(ctx, func(ctx context.Context) error {
		return stages.WithRunLock(ctx, opts, step)
	})
	result := audit.ResultSuccess
	if err != nil {
		result = audit.ResultFailure
		if exitCode(err) == exitNotAuthorised {
			result = audit.ResultDenied
		}
	}
	s.events = append(s.events, s.run.End(s.d.now(), result))
	s.spoolEvents()
	return err
}

// spoolEvents stores the run's audit events in the audit bucket under
// audit/deployer/, after the batches spooled by earlier runs. On a fresh lab,
// without object store access, or when the bucket does not answer, the
// events stay in the spool on the state volume for a later run.
func (s *session) spoolEvents() {
	if len(s.events) == 0 {
		return
	}
	defer func() { s.events = nil }()
	if w := s.auditWriter(); w != nil {
		if _, err := w.Flush(context.Background()); err == nil {
			err := w.Write(context.Background(), s.events)
			var se *audit.SpooledError
			if err == nil || errors.As(err, &se) {
				return
			}
			_, _ = fmt.Fprintf(s.d.stderr, "officina-bootloader: audit events could not be kept: %v\n", err)
			return
		}
	}
	if _, err := audit.Spool(s.d.stateDir, s.events, s.d.now()); err != nil {
		_, _ = fmt.Fprintf(s.d.stderr, "officina-bootloader: audit events could not be kept: %v\n", err)
	}
}

// auditWriter returns the writer of the audit bucket, or nil on a fresh lab
// or without object store access (the events are then only spooled).
func (s *session) auditWriter() *audit.Writer {
	src, ok := s.objectStore()
	if !ok || s.fresh() {
		return nil
	}
	return &audit.Writer{
		Endpoint:      s.d.s3Endpoint,
		Bucket:        audit.Bucket,
		Credentials:   src,
		HTTPClient:    s.d.s3HTTP,
		StateDir:      s.d.stateDir,
		RetentionDays: s.cfg.Evidence.RetentionDays,
		Now:           s.d.now,
	}
}

func exitCode(err error) int {
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	var c interface{ ExitCode() int }
	if errors.As(err, &c) {
		return c.ExitCode()
	}
	return exitInternal
}

// asExit turns an error of a library into an exitError.
func asExit(err error, name string) error {
	var ee *exitError
	if err == nil || errors.As(err, &ee) {
		return err
	}
	return &exitError{code: exitCode(err), name: name, msg: err.Error()}
}

// runPlan is the plan command.
func runPlan(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
	s, err := startSession(ctx, d, g, self, "plan")
	if err != nil {
		return err
	}
	var p *planner.Plan
	err = s.withLock(ctx, func(ctx context.Context) error {
		p, err = s.makePlan(ctx)
		return err
	})
	if err != nil {
		return asExit(err, "plan-failed")
	}
	if err := writePlan(s.d.stdout, g.output, p); err != nil {
		return &exitError{code: exitInternal, name: "output", msg: err.Error()}
	}
	if len(p.ApplyBlockers) > 0 {
		return &exitError{code: exitEnvironment, name: "apply-blocked", msg: fmt.Sprintf("%d apply blocker(s)", len(p.ApplyBlockers)), quiet: true}
	}
	return nil
}

// makePlan runs preflight, the infrastructure diff and the GitOps diff, in
// that order, and merges them. On a fresh lab it records the first plan of
// the install cycle on the state volume, never on a server.
func (s *session) makePlan(ctx context.Context) (*planner.Plan, error) {
	env, err := s.d.preflight(ctx, preflightInput{
		Config: s.cfg, Transport: s.d.transport, Kube: s.kube, FileRoot: s.d.fsRoot, StateDir: s.d.stateDir,
	})
	if err != nil {
		return nil, &exitError{code: exitEnvironment, name: "preflight-failed", msg: "preflight: " + err.Error()}
	}
	hw, err := preflight.HandoverWarnings(s.d.stateDir)
	if err != nil {
		return nil, err
	}
	for _, w := range hw {
		env.Warnings = append(env.Warnings, planner.Warning{Name: w.Name, Message: w.Message})
	}

	if err := s.recordFirstPlan(ctx); err != nil {
		return nil, err
	}

	planDir := filepath.Join(s.d.stateDir, "plans", s.runID)
	if err := os.MkdirAll(planDir, 0o700); err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(planDir) }()
	runners, err := s.planRunners(planDir)
	if err != nil {
		return nil, &exitError{code: exitEnvironment, name: "diff-failed", msg: err.Error()}
	}
	src, err := planner.Collect(ctx, runners)
	if err != nil {
		return nil, &exitError{code: exitEnvironment, name: "diff-failed", msg: err.Error()}
	}
	p, err := planner.Build(planner.Header{
		RunID:          s.runID,
		LabName:        s.cfg.Lab.Name,
		GitRevision:    s.cfg.Git.Revision,
		DeployerDigest: s.self.Digest(),
		ConfigHash:     s.cfgHash,
		Operator:       s.operator,
	}, env, src)
	if err != nil {
		return nil, err
	}
	if err := s.addPools(ctx, p); err != nil {
		return nil, &exitError{code: exitEnvironment, name: "node-pools", msg: "node pools: " + err.Error()}
	}
	planner.ApplyBaseline(p, s.latestInstallation(ctx))
	if err := s.addLabState(ctx, p); err != nil {
		return nil, &exitError{code: exitEnvironment, name: "lab-state", msg: err.Error()}
	}
	return p, nil
}

// writePlan prints the plan as one JSON document or as text.
func writePlan(w io.Writer, format string, p *planner.Plan) error {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "plan %s for lab %s at revision %s\n", p.RunID, p.LabName, p.GitRevision)
	who := p.Operator.Username
	if !p.Operator.Verified {
		who += " (unverified)"
	}
	fmt.Fprintf(&b, "operator: %s\n", who)
	for _, r := range p.Preflight {
		fmt.Fprintf(&b, "%-26s %s\n", r.Name, r.Verdict)
	}
	for _, c := range p.Infrastructure.Changes {
		fmt.Fprintf(&b, "  %-7s %s %s (%s)\n", c.Action, c.Stage, c.Resource, c.Reason)
	}
	for _, c := range p.GitOps.Changes {
		fmt.Fprintf(&b, "  %-7s %s %s (%s)\n", c.Action, c.Application, c.Resource, c.Reason)
	}
	for _, dr := range p.Drift {
		fmt.Fprintf(&b, "drift: %s %s%s %s\n", dr.Layer, dr.Stage, dr.Application, dr.Resource)
	}
	fmt.Fprintf(&b, "%d change(s)\n", p.ChangeCount)
	for _, w := range p.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", w.Message)
	}
	for _, bl := range p.ApplyBlockers {
		fmt.Fprintf(&b, "apply blocker %s: %s\n", bl.Name, bl.Reason)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package secretrotation is the conformance scenario conf.secret-rotation:
// while sign-on, audit, identity-provider and registry probes run, a full
// rotation of every rotatable generated secret keeps every tool working;
// right after it each confidential client accepts its previous and its new
// secret; the dual-key credentials end with one active credential; a second
// run and a plan change nothing; smoke.secret-age passes; and no secret value
// reaches the workflow logs or the audit bucket.
package secretrotation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.secret-rotation"

// Check is the registration of conf.secret-rotation.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// Tools whose single sign-on is probed every 30 seconds.
var Tools = []string{"argocd", "argo-workflows", "harbor", "openbao"}

// Snapshot is the metadata of one managed secret (never its value).
type Snapshot struct {
	Version   int
	RotatedAt time.Time
}

// PullFailure is a failed registry pull of the probes.
type PullFailure struct {
	At time.Time
	// DuringRestart is true when a registry component was restarting.
	DuringRestart bool
	// RetrySucceeded is true when the retry of the pull succeeded.
	RetrySucceeded bool
}

// Probes is what the continuous probes saw.
type Probes struct {
	SSOFailures      map[string]int
	AuditFailures    int
	KeycloakFailures int
	PullFailures     []PullFailure
}

// Workflow is the outcome of one submission of the rotation template.
type Workflow struct {
	Name    string
	Phase   string
	Changes int
}

// Credentials counts the active credentials of the dual-key entries.
type Credentials struct {
	// RGWKeys is the number of access keys per S3 store user.
	RGWKeys map[string]int
	// DatabaseRoles is the number of identity-provider database login
	// roles with a valid password.
	DatabaseRoles int
}

// Source drives the lab.
type Source interface {
	Rotatable(ctx context.Context) ([]string, error)
	Snapshot(ctx context.Context) (map[string]Snapshot, error)
	StartProbes(ctx context.Context) (stop func() (Probes, error), err error)
	// Submit submits the rotation template as officina-admin through the
	// workflow API and waits for it.
	Submit(ctx context.Context, scope string) (Workflow, error)
	// PreviousAndNewAccepted reports per confidential client whether both its
	// previous and its new secret are accepted.
	PreviousAndNewAccepted(ctx context.Context) (map[string]bool, error)
	// SSOWithNewSecret reports per tool whether a sign-on works now.
	SSOWithNewSecret(ctx context.Context) (map[string]bool, error)
	Credentials(ctx context.Context) (Credentials, error)
	PlanChanges(ctx context.Context) (int, error)
	SecretAgeVerdict(ctx context.Context) (checks.Verdict, error)
	// CanaryFound searches the workflow logs and the audit bucket for any
	// secret value.
	CanaryFound(ctx context.Context) (bool, error)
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

// Evaluate runs the scenario and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	d := map[string]any{}
	err := evaluate(ctx, src, &p, d)
	if errors.Is(err, ErrUnavailable) {
		p.Addf("%v", err)
		err = nil
	}
	if err != nil {
		return checks.Report{}, err
	}
	return p.Report(d), nil
}

func evaluate(ctx context.Context, src Source, p *labkit.Problems, d map[string]any) error {
	names, err := src.Rotatable(ctx)
	if err != nil {
		return err
	}
	before, err := src.Snapshot(ctx)
	if err != nil {
		return err
	}
	stop, err := src.StartProbes(ctx)
	if err != nil {
		return err
	}
	wf, werr := src.Submit(ctx, "all")
	var both map[string]bool
	if werr == nil {
		both, werr = src.PreviousAndNewAccepted(ctx)
	}
	probes, perr := stop()
	if werr != nil {
		return werr
	}
	if perr != nil {
		return perr
	}
	d["workflow"] = wf
	if wf.Phase != "Succeeded" {
		p.Addf("rotation %s with scope all ended %s", wf.Name, wf.Phase)
	}
	after, err := src.Snapshot(ctx)
	if err != nil {
		return err
	}
	var rotated []string
	for _, n := range names {
		b, a := before[n], after[n]
		if a.Version <= b.Version || !a.RotatedAt.After(b.RotatedAt) {
			p.Addf("%s has no new value and rotatedAt", n)
			continue
		}
		rotated = append(rotated, n)
	}
	d["rotated"] = rotated
	for client, ok := range both {
		if !ok {
			p.Addf("client %s does not accept both its previous and its new secret right after the rotation", client)
		}
	}
	sso, err := src.SSOWithNewSecret(ctx)
	if err != nil {
		return err
	}
	for _, t := range Tools {
		if !sso[t] {
			p.Addf("%s does not accept a sign-on with the new secret", t)
		}
		if probes.SSOFailures[t] > 0 {
			p.Addf("%d sign-on probes of %s failed during the rotation", probes.SSOFailures[t], t)
		}
	}
	if probes.AuditFailures > 0 || probes.KeycloakFailures > 0 {
		p.Addf("probes failed during the rotation: audit %d, identity provider %d", probes.AuditFailures, probes.KeycloakFailures)
	}
	for _, f := range probes.PullFailures {
		if !f.DuringRestart || !f.RetrySucceeded {
			p.Addf("a registry pull failed at %s (during a restart %t, retry succeeded %t)", f.At.Format(time.RFC3339), f.DuringRestart, f.RetrySucceeded)
		}
	}
	creds, err := src.Credentials(ctx)
	if err != nil {
		return err
	}
	users := make([]string, 0, len(creds.RGWKeys))
	for u := range creds.RGWKeys {
		users = append(users, u)
	}
	slices.Sort(users)
	for _, u := range users {
		if creds.RGWKeys[u] != 1 {
			p.Addf("%s holds %d access keys after the rotation, want 1", u, creds.RGWKeys[u])
		}
	}
	if creds.DatabaseRoles != 1 {
		p.Addf("%d database login roles have a valid password after the rotation, want 1", creds.DatabaseRoles)
	}
	second, err := src.Submit(ctx, "due")
	if err != nil {
		return err
	}
	if second.Phase != "Succeeded" || second.Changes != 0 {
		p.Addf("the second run with scope due: %s, changes %d (want Succeeded, 0)", second.Phase, second.Changes)
	}
	changes, err := src.PlanChanges(ctx)
	if err != nil {
		return err
	}
	if changes != 0 {
		p.Addf("plan reports %d changes after the rotation, want 0", changes)
	}
	verdict, err := src.SecretAgeVerdict(ctx)
	if err != nil {
		return err
	}
	if verdict != checks.Pass {
		p.Addf("smoke.secret-age is %s after the rotation", verdict)
	}
	leak, err := src.CanaryFound(ctx)
	if err != nil {
		return err
	}
	if leak {
		p.Addf("a secret value was found in the workflow logs or the audit bucket")
	}
	return nil
}

// LabSource drives a lab. The rotation workflow comes with single sign-on;
// until then Rotatable reports ErrUnavailable.
type LabSource struct {
	Lab *confkit.Lab
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

// Rotatable implements Source.
func (s *LabSource) Rotatable(context.Context) ([]string, error) {
	return nil, needs("the WorkflowTemplate officina-secret-rotation and a metadata-only secret store credential")
}

// Snapshot implements Source.
func (s *LabSource) Snapshot(context.Context) (map[string]Snapshot, error) {
	return nil, needs("a metadata-only secret store credential")
}

// StartProbes implements Source.
func (s *LabSource) StartProbes(context.Context) (func() (Probes, error), error) {
	return nil, needs("single sign-on of the platform tools")
}

// Submit implements Source.
func (s *LabSource) Submit(context.Context, string) (Workflow, error) {
	return Workflow{}, needs("the WorkflowTemplate officina-secret-rotation")
}

// PreviousAndNewAccepted implements Source.
func (s *LabSource) PreviousAndNewAccepted(context.Context) (map[string]bool, error) {
	return nil, needs("the confidential clients of realm officina")
}

// SSOWithNewSecret implements Source.
func (s *LabSource) SSOWithNewSecret(context.Context) (map[string]bool, error) {
	return nil, needs("single sign-on of the platform tools")
}

// Credentials implements Source.
func (s *LabSource) Credentials(context.Context) (Credentials, error) {
	return Credentials{}, needs("the S3 store's administration API and the identity provider's database")
}

// PlanChanges implements Source.
func (s *LabSource) PlanChanges(ctx context.Context) (int, error) {
	if s.Lab == nil {
		return 0, needs("the deployer")
	}
	_, plan, err := confkit.RunPlan(ctx, s.Lab)
	if err != nil {
		return 0, err
	}
	return plan.ChangeCount, nil
}

// SecretAgeVerdict implements Source.
func (s *LabSource) SecretAgeVerdict(context.Context) (checks.Verdict, error) {
	return "", needs("smoke.secret-age on this lab")
}

// CanaryFound implements Source.
func (s *LabSource) CanaryFound(context.Context) (bool, error) {
	return false, needs("the canary search of conf.no-secret-leak over the workflow logs")
}

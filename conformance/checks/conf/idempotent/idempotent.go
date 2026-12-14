// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package idempotent is the conformance scenario conf.idempotent: an
// unchanged lab plans no change; a new administrator e-mail plans exactly one
// change (the handshake Application), apply makes exactly that change and a
// second apply and plan change nothing; the first administrator keeps its
// user ID and gets no new required action or hand-over; a replaced
// certificate authority is refused by plan and apply with nothing changed.
package idempotent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.idempotent"

// Check is the registration of conf.idempotent.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// FormPlan is the documented plan of an installed lab.
const FormPlan = "officina-bootloader plan"

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormPlan}

// The one change a new administrator e-mail plans.
const (
	RootApplication   = "officina-sdv"
	EmailResource     = "Application/handshake"
	EmailReason       = "config: administrator.email"
	StorageResource   = "Application/handshake-storage"
	CABlocker         = "ca.changed"
	CABlockerField    = "certificateAuthority"
	exitApplyBlocked  = confkit.ExitPreflight
	defaultEmailLocal = "officina-conformance-idempotent"
)

// Variant selects the configuration a deployer command reads.
type Variant int

// Configurations of the scenario.
const (
	Original Variant = iota
	NewEmail
	OtherCA
)

func (v Variant) String() string {
	return [...]string{"original", "new administrator e-mail", "other certificate authority"}[v]
}

// AdminUser is the first administrator as the identity provider has it.
type AdminUser struct {
	ID              string
	Email           string
	RequiredActions []string
}

// Source drives the lab.
type Source interface {
	Plan(ctx context.Context, v Variant) (labkit.DeployerResult, error)
	Apply(ctx context.Context, v Variant) (labkit.DeployerResult, error)
	// NewEmail is the e-mail of the NewEmail variant.
	NewEmail() string
	Snapshot(ctx context.Context) (confkit.ClusterSnapshot, error)
	// Allowed reports the cluster differences an apply of the handshake
	// Application may make (its own objects and job runs).
	Allowed(o confkit.Object, change string) bool
	FirstAdmin(ctx context.Context) (AdminUser, error)
	HandoverFiles() ([]string, error)
	// CAState fingerprints the CA Secret, the lab-ca ConfigMap and the
	// certificates the gateway serves.
	CAState(ctx context.Context) (string, error)
	Close()
	// RunDocumented runs the documented plan.
	confkit.Documented
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	defer src.Close()
	return Evaluate(ctx, src)
}

// Change is a change of the plan or of apply's applied list.
type Change struct {
	Stage       string `json:"stage,omitempty"`
	Application string `json:"application,omitempty"`
	Resource    string `json:"resource"`
	Action      string `json:"action"`
	Reason      string `json:"reason,omitempty"`
}

func (c Change) String() string {
	where := c.Stage
	if c.Application != "" {
		where = c.Application
	}
	return fmt.Sprintf("%s %s %s (%s)", c.Action, where, c.Resource, c.Reason)
}

// Document is the part of the plan and apply output the scenario reads.
type Document struct {
	ChangeCount    int `json:"changeCount"`
	Infrastructure struct {
		Changes []Change `json:"changes"`
	} `json:"infrastructure"`
	GitOps struct {
		Changes []Change `json:"changes"`
	} `json:"gitops"`
	ApplyBlockers []confkit.Named `json:"applyBlockers"`
	Applied       *struct {
		Infrastructure []Change `json:"infrastructure"`
		GitOps         []Change `json:"gitops"`
	} `json:"applied"`
}

// Parse reads the JSON document of plan or apply.
func Parse(out []byte) (Document, error) {
	var d Document
	if err := json.Unmarshal(out, &d); err != nil {
		return Document{}, fmt.Errorf("deployer output: %w", err)
	}
	return d, nil
}

func (d Document) changes() []Change {
	return append(append([]Change{}, d.Infrastructure.Changes...), d.GitOps.Changes...)
}

func strs(cs []Change) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.String())
	}
	return out
}

// sameChange compares by place, resource and action; the applied list
// carries the plan's reasons.
func sameChange(a, b Change) bool {
	return a.Stage == b.Stage && a.Application == b.Application && a.Resource == b.Resource && a.Action == b.Action
}

func sameChanges(a, b []Change) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.ContainsFunc(b, func(y Change) bool { return sameChange(x, y) }) {
			return false
		}
	}
	return true
}

// Evaluate runs the scenario and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	d := map[string]any{}
	docs := &confkit.Docs{}
	res, ok, err := docs.Run(ctx, src, FormPlan, confkit.DocsInput{User: confkit.UserAdmin})
	if err != nil {
		return checks.Report{}, err
	}
	if !ok {
		p.Addf("the documented plan of the unchanged lab exited %d", res.ExitCode)
	}
	err = evaluate(ctx, src, &p, d)
	if errors.Is(err, ErrUnavailable) {
		p.Addf("%v", err)
		err = nil
	}
	if err != nil {
		return checks.Report{}, err
	}
	docs.Into(d)
	return p.Report(d), nil
}

// plan runs plan with a variant and parses its document.
func plan(ctx context.Context, src Source, v Variant) (labkit.DeployerResult, Document, error) {
	res, err := src.Plan(ctx, v)
	if err != nil {
		return res, Document{}, err
	}
	doc, err := Parse(res.Stdout)
	if err != nil {
		return res, Document{}, fmt.Errorf("plan with the %s: %w", v, err)
	}
	return res, doc, nil
}

func zeroPlan(ctx context.Context, src Source, p *labkit.Problems, v Variant, when string) error {
	res, doc, err := plan(ctx, src, v)
	if err != nil {
		return err
	}
	if res.ExitCode != confkit.ExitOK || doc.ChangeCount != 0 {
		p.Addf("plan %s: exit %d with %d change(s) %v; want exit 0 and no change", when, res.ExitCode, doc.ChangeCount, strs(doc.changes()))
	}
	return nil
}

func evaluate(ctx context.Context, src Source, p *labkit.Problems, d map[string]any) error {
	if err := zeroPlan(ctx, src, p, Original, "of the unchanged lab"); err != nil {
		return err
	}

	// A new administrator e-mail plans exactly the handshake Application.
	res, planned, err := plan(ctx, src, NewEmail)
	if err != nil {
		return err
	}
	want := Change{Application: RootApplication, Resource: EmailResource, Action: "update", Reason: EmailReason}
	got := planned.changes()
	d["emailPlan"] = strs(got)
	if res.ExitCode != confkit.ExitOK || len(got) != 1 || got[0] != want {
		p.Addf("plan after the e-mail change lists %v (exit %d); want exactly %v", strs(got), res.ExitCode, want)
	}
	if slices.ContainsFunc(got, func(c Change) bool { return c.Resource == StorageResource }) {
		p.Addf("plan after the e-mail change lists %s", StorageResource)
	}

	adminBefore, err := src.FirstAdmin(ctx)
	if err != nil {
		return err
	}
	handoverBefore, err := src.HandoverFiles()
	if err != nil {
		return err
	}
	before, err := src.Snapshot(ctx)
	if err != nil {
		return err
	}
	res, err = src.Apply(ctx, NewEmail)
	if err != nil {
		return err
	}
	applied, err := Parse(res.Stdout)
	if err != nil {
		return err
	}
	if res.ExitCode != confkit.ExitOK || applied.Applied == nil {
		p.Addf("apply after the e-mail change exited %d without an applied list", res.ExitCode)
	} else {
		made := append(append([]Change{}, applied.Applied.Infrastructure...), applied.Applied.GitOps...)
		d["applied"] = strs(made)
		if !sameChanges(made, got) {
			p.Addf("apply made %v; its plan listed %v", strs(made), strs(got))
		}
	}
	after, err := src.Snapshot(ctx)
	if err != nil {
		return err
	}
	var extra []string
	for _, df := range confkit.DiffCluster(before, after, src.Allowed) {
		if !df.Allowed {
			extra = append(extra, df.Change+" "+df.String())
		}
	}
	d["unplannedObjects"] = extra
	if len(extra) > 0 {
		p.Addf("apply changed cluster objects outside the planned change: %s", strings.Join(extra, "; "))
	}

	res, err = src.Apply(ctx, NewEmail)
	if err != nil {
		return err
	}
	again, err := Parse(res.Stdout)
	if err != nil {
		return err
	}
	if res.ExitCode != confkit.ExitOK || again.Applied == nil || len(again.Applied.Infrastructure)+len(again.Applied.GitOps) != 0 {
		p.Addf("second apply exited %d or made changes", res.ExitCode)
	}
	if err := zeroPlan(ctx, src, p, NewEmail, "after the second apply"); err != nil {
		return err
	}

	adminAfter, err := src.FirstAdmin(ctx)
	if err != nil {
		return err
	}
	if adminAfter.ID != adminBefore.ID {
		p.Addf("the first administrator's user ID changed")
	}
	if adminAfter.Email != src.NewEmail() {
		p.Addf("the first administrator's e-mail is %q, want %q", adminAfter.Email, src.NewEmail())
	}
	for _, a := range adminAfter.RequiredActions {
		if !slices.Contains(adminBefore.RequiredActions, a) {
			p.Addf("the first administrator got the new required action %q", a)
		}
	}
	handoverAfter, err := src.HandoverFiles()
	if err != nil {
		return err
	}
	if !slices.Equal(handoverAfter, handoverBefore) {
		p.Addf("hand-over files changed: before %v, after %v", handoverBefore, handoverAfter)
	}

	// Back to the original e-mail, then the certificate authority.
	res, err = src.Apply(ctx, Original)
	if err != nil {
		return err
	}
	if res.ExitCode != confkit.ExitOK {
		p.Addf("apply restoring the original e-mail exited %d", res.ExitCode)
	}
	return evaluateCA(ctx, src, p, d)
}

func evaluateCA(ctx context.Context, src Source, p *labkit.Problems, d map[string]any) error {
	caBefore, err := src.CAState(ctx)
	if err != nil {
		return err
	}
	res, doc, err := plan(ctx, src, OtherCA)
	if err != nil {
		return err
	}
	blocked := slices.ContainsFunc(doc.ApplyBlockers, func(b confkit.Named) bool {
		return b.Name == CABlocker && strings.Contains(b.Reason, CABlockerField)
	})
	d["caPlanExit"] = res.ExitCode
	if res.ExitCode != exitApplyBlocked || !blocked {
		p.Addf("plan with another certificate authority exited %d without the apply blocker %s naming %s", res.ExitCode, CABlocker, CABlockerField)
	}
	res, err = src.Apply(ctx, OtherCA)
	if err != nil {
		return err
	}
	d["caApplyExit"] = res.ExitCode
	if res.ExitCode != exitApplyBlocked {
		p.Addf("apply with another certificate authority exited %d, want %d", res.ExitCode, exitApplyBlocked)
	}
	caAfter, err := src.CAState(ctx)
	if err != nil {
		return err
	}
	if caAfter != caBefore {
		p.Addf("the certificate authority in the lab changed although plan and apply refused")
	}
	return zeroPlan(ctx, src, p, Original, "with the original certificate authority files")
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package planreadonly is the conformance scenario conf.plan-readonly: plan
// changes nothing on any server, and in the cluster and the buckets only the
// temporary writes of the command-line contract, on a fresh lab (the first
// plan of an install cycle) and on an installed lab, also with a pending
// evidence record and with an unverified identity during an identity
// provider outage.
package planreadonly

import (
	"context"
	"reflect"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.plan-readonly"

// Check is the registration of conf.plan-readonly.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// Names of the temporary writes plan may make.
const (
	RunLease        = "officina-system/officina-bootloader-run"
	StateLockPrefix = "officina-system/lock-tfstate-default-"
	AlertsConfigMap = "officina-system/break-glass-alerts"
	UnverifiedEvent = "UnverifiedIdentityRun"
)

// The documented plans: the scenario's plans are these forms, as written.
const (
	FormPlanOperator     = `officina-bootloader plan --operator "<your name>"`
	FormPlanOperatorJSON = `officina-bootloader plan --operator "<your name>" --output json > plan.json`
	FormPlan             = `officina-bootloader plan`
	FormPlanJSON         = `officina-bootloader plan --output json > plan.json`
	FormPlanUnverified   = `officina-bootloader plan --unverified-identity --operator "<your name>" --reason "<why the identity provider cannot be used>"`
	unverifiedReason     = "conformance check of plan during an identity provider outage"
)

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormPlanOperator, FormPlanOperatorJSON, FormPlan, FormPlanJSON, FormPlanUnverified}

// Snapshot is the state compared around one plan.
type Snapshot struct {
	Servers map[string]confkit.ServerSnapshot
	Cluster confkit.ClusterSnapshot
	Records []string // keys under records/<lab>/ in the evidence bucket
	Pending []string // pending evidence records on the state volume
	Events  int      // UnverifiedIdentityRun events
}

// Source drives the lab.
type Source interface {
	// RunDocumented runs the documented plans.
	confkit.Documented
	// Installed reports whether the lab has a cluster.
	Installed(ctx context.Context) (bool, error)
	Snapshot(ctx context.Context, installed bool) (Snapshot, error)
	// HeldLocks lists the run Lease and state-lock Leases that still have a holder.
	HeldLocks(ctx context.Context) ([]string, error)
	// ClearInstallState moves install-state.json off the state volume.
	ClearInstallState() error
	// FirstPlanRecorded reports whether install-state.json holds firstPlanAt.
	FirstPlanRecorded() (bool, error)
	// PlacePendingRecord puts a pending evidence record on the state volume.
	PlacePendingRecord() (remove func() error, err error)
	BlockIdentityProvider(ctx context.Context) (unblock func() error, err error)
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
	return Evaluate(ctx, src)
}

// CaseResult is the result of one plan.
type CaseResult struct {
	Case                   string         `json:"case"`
	PlanExit               int            `json:"planExit"`
	ServerDiffs            []string       `json:"serverDiffs"`
	ClusterDiffs           []confkit.Diff `json:"clusterDiffs"`
	LocksHeldAfterRun      []string       `json:"locksHeldAfterRun"`
	PendingRecordsUploaded bool           `json:"pendingRecordsUploaded"`
}

func allowed(unverified bool) func(confkit.Object, string) bool {
	return func(o confkit.Object, change string) bool {
		key := o.Namespace + "/" + o.Name
		return unverified && o.Resource == "configmaps" && key == AlertsConfigMap && change == "changed"
	}
}

// Evaluate runs the cases that apply to the lab's state.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	docs := &confkit.Docs{}
	installed, err := src.Installed(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	var cases []CaseResult
	add := func(c planInput) error {
		r, err := planCase(ctx, src, docs, c, installed, &p)
		if err == nil {
			cases = append(cases, r)
		}
		return err
	}
	if !installed {
		if err := src.ClearInstallState(); err != nil {
			return checks.Report{}, err
		}
		if err := add(planInput{name: "fresh", form: FormPlanOperator}); err != nil {
			return checks.Report{}, err
		}
		if ok, err := src.FirstPlanRecorded(); err != nil {
			return checks.Report{}, err
		} else if !ok {
			p.Addf("fresh: install-state.json does not hold firstPlanAt after the first plan")
		}
		if err := add(planInput{name: "fresh, JSON output", form: FormPlanOperatorJSON}); err != nil {
			return checks.Report{}, err
		}
	} else {
		if err := add(planInput{name: "installed", form: FormPlan}); err != nil {
			return checks.Report{}, err
		}
		if err := add(planInput{name: "installed, operator named", form: FormPlanOperator}); err != nil {
			return checks.Report{}, err
		}
		remove, err := src.PlacePendingRecord()
		if err != nil {
			return checks.Report{}, err
		}
		err = add(planInput{name: "installed with a pending record", form: FormPlanJSON})
		if rerr := remove(); err == nil && rerr != nil {
			err = rerr
		}
		if err != nil {
			return checks.Report{}, err
		}
		if err := add(planInput{name: "installed, operator named, JSON output", form: FormPlanOperatorJSON}); err != nil {
			return checks.Report{}, err
		}
		unblock, err := src.BlockIdentityProvider(ctx)
		if err != nil {
			return checks.Report{}, err
		}
		err = add(planInput{name: "installed, unverified identity", form: FormPlanUnverified, unverified: true,
			values: map[string]string{"<why the identity provider cannot be used>": unverifiedReason}})
		if uerr := unblock(); err == nil && uerr != nil {
			err = uerr
		}
		if err != nil {
			return checks.Report{}, err
		}
	}
	d := map[string]any{"installed": installed, "cases": cases}
	docs.Into(d)
	return p.Report(d), nil
}

// planInput is one plan of the scenario: a documented form and its values.
type planInput struct {
	name       string
	form       string
	unverified bool
	values     map[string]string
}

func planCase(ctx context.Context, src Source, docs *confkit.Docs, in planInput, installed bool, p *labkit.Problems) (CaseResult, error) {
	name, unverified := in.name, in.unverified
	c := CaseResult{Case: name, ServerDiffs: []string{}, ClusterDiffs: []confkit.Diff{}, LocksHeldAfterRun: []string{}}
	before, err := src.Snapshot(ctx, installed)
	if err != nil {
		return c, err
	}
	user := confkit.UserAdmin
	if unverified || !installed {
		user = "" // no sign-in: the identity provider is blocked or not there yet
	}
	res, ok, err := docs.Run(ctx, src, in.form, confkit.DocsInput{Values: in.values, User: user}, confkit.ExitOK, confkit.ExitPreflight)
	if err != nil {
		return c, err
	}
	c.PlanExit = res.ExitCode
	after, err := src.Snapshot(ctx, installed)
	if err != nil {
		return c, err
	}
	if !ok {
		p.Addf("%s: plan exited %d", name, res.ExitCode)
	}
	for s, b := range before.Servers {
		c.ServerDiffs = append(c.ServerDiffs, confkit.DiffServer(s, b, after.Servers[s])...)
	}
	if len(c.ServerDiffs) > 0 {
		p.Addf("%s: plan changed servers: %s", name, strings.Join(c.ServerDiffs, "; "))
	}
	if installed {
		for _, d := range confkit.DiffCluster(before.Cluster, after.Cluster, allowed(unverified)) {
			c.ClusterDiffs = append(c.ClusterDiffs, d)
			if !d.Allowed {
				p.Addf("%s: plan %s %s", name, d.Change, d.Object)
			}
		}
		if c.LocksHeldAfterRun, err = src.HeldLocks(ctx); err != nil {
			return c, err
		}
		for _, l := range c.LocksHeldAfterRun {
			p.Addf("%s: lock %s is still held after plan", name, l)
		}
		if n := after.Events - before.Events; unverified && n != 1 || !unverified && n != 0 {
			p.Addf("%s: %d new %s events, want %d", name, n, UnverifiedEvent, map[bool]int{true: 1}[unverified])
		}
		if !reflect.DeepEqual(before.Records, after.Records) {
			p.Addf("%s: objects under records/ changed", name)
		}
	}
	if !reflect.DeepEqual(before.Pending, after.Pending) {
		c.PendingRecordsUploaded = true
		p.Addf("%s: the pending evidence records changed (%v -> %v)", name, before.Pending, after.Pending)
	}
	return c, nil
}

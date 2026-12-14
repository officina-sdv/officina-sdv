// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package interrupted is the conformance scenario conf.interrupted: the
// deployer killed once in each stage, and a server rebooted during stage 1,
// never needs a manual step: the next apply completes and smoke passes. A
// first install killed right after the secret store's init re-initialises it
// with exactly one new hand-over file and an audited re-initialisation; one
// killed during its configuration resumes with the recovery shares, from the
// hand-over file or typed at a terminal, without a second hand-over; the
// unseal key can be recovered afterwards.
package interrupted

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.interrupted"

// Check is the registration of conf.interrupted.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// ReinitAction is the audit action of a re-initialised secret store.
const ReinitAction = "deployer.openbao-reinit"

// Stages of apply.
const Stages = 5

// FaultPoint is where a run is interrupted.
type FaultPoint string

// Fault points of the scenario besides the stages.
const (
	// AfterInit kills the deployer right after the secret store's init,
	// before the hand-over file is written.
	AfterInit FaultPoint = "after-init"
	// DuringConfiguration kills it while the secret store is configured,
	// after the hand-over file was written.
	DuringConfiguration FaultPoint = "during-configuration"
)

// InStage is the fault point of a kill during a stage.
func InStage(n int) FaultPoint { return FaultPoint(fmt.Sprintf("stage-%d", n)) }

// Source drives the lab.
type Source interface {
	// ResetToEmpty reverts the servers to the empty lab and clears the
	// deployer's state of the previous install (keeping nothing).
	ResetToEmpty(ctx context.Context) error
	// Interrupt runs apply and kills the deployer at the fault point.
	Interrupt(ctx context.Context, at FaultPoint) error
	// RebootDuringStage1 runs apply and reboots one server during stage 1.
	RebootDuringStage1(ctx context.Context) (labkit.DeployerResult, error)
	// Apply runs apply; recoveryShares, when set, are typed at a terminal.
	Apply(ctx context.Context, recoveryShares []string) (labkit.DeployerResult, error)
	HandoverFiles() ([]string, error)
	// HandoverShares are the share sets the hand-over files on the state
	// volume hold (kept in memory only).
	HandoverShares() (confkit.Shares, error)
	// MoveHandoverAway moves every hand-over file off the state volume and
	// returns the recovery shares they held.
	MoveHandoverAway() ([]string, error)
	// ReinitEvents counts the re-initialisation audit events.
	ReinitEvents(ctx context.Context) (int, error)
	// RecoverUnsealKey runs recover-unseal-key with three unseal-key shares.
	RecoverUnsealKey(ctx context.Context) (labkit.DeployerResult, error)
	Smoke(ctx context.Context) (bool, error)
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

// completes runs apply after an interruption and checks it ends without a
// manual step and that smoke passes.
func completes(ctx context.Context, src Source, p *labkit.Problems, what string, shares []string) error {
	res, err := src.Apply(ctx, shares)
	if err != nil {
		return err
	}
	if res.ExitCode != confkit.ExitOK {
		p.Addf("%s: the next apply exited %d", what, res.ExitCode)
		return nil
	}
	ok, err := src.Smoke(ctx)
	if err != nil {
		return err
	}
	if !ok {
		p.Addf("%s: smoke does not pass after the next apply", what)
	}
	return nil
}

func evaluate(ctx context.Context, src Source, p *labkit.Problems, d map[string]any) error {
	for n := 1; n <= Stages; n++ {
		if err := src.Interrupt(ctx, InStage(n)); err != nil {
			return err
		}
		if err := completes(ctx, src, p, fmt.Sprintf("killed in stage %d", n), nil); err != nil {
			return err
		}
	}
	res, err := src.RebootDuringStage1(ctx)
	if err != nil {
		return err
	}
	d["rebootApplyExit"] = res.ExitCode
	if err := completes(ctx, src, p, "server rebooted during stage 1", nil); err != nil {
		return err
	}
	if err := afterInit(ctx, src, p, d); err != nil {
		return err
	}
	for _, keepFile := range []bool{true, false} {
		if err := duringConfiguration(ctx, src, p, d, keepFile); err != nil {
			return err
		}
	}
	res, err = src.RecoverUnsealKey(ctx)
	if err != nil {
		return err
	}
	if res.ExitCode != confkit.ExitOK {
		p.Addf("recover-unseal-key after the resumed install exited %d", res.ExitCode)
	}
	ok, err := src.Smoke(ctx)
	if err != nil {
		return err
	}
	if !ok {
		p.Addf("smoke does not pass after recover-unseal-key")
	}
	return nil
}

// afterInit is case 1: killed after init, before the hand-over file.
func afterInit(ctx context.Context, src Source, p *labkit.Problems, d map[string]any) error {
	if err := src.ResetToEmpty(ctx); err != nil {
		return err
	}
	if err := src.Interrupt(ctx, AfterInit); err != nil {
		return err
	}
	before, err := src.HandoverFiles()
	if err != nil {
		return err
	}
	events, err := src.ReinitEvents(ctx)
	if err != nil {
		return err
	}
	if err := completes(ctx, src, p, "killed after init", nil); err != nil {
		return err
	}
	after, err := src.HandoverFiles()
	if err != nil {
		return err
	}
	var added []string
	for _, f := range after {
		if !slices.Contains(before, f) {
			added = append(added, f)
		}
	}
	d["afterInitNewHandoverFiles"] = added
	if len(added) != 1 {
		p.Addf("killed after init: %d new hand-over file(s) %v, want exactly one", len(added), added)
	}
	now, err := src.ReinitEvents(ctx)
	if err != nil {
		return err
	}
	if now-events != 1 {
		p.Addf("killed after init: %d %s audit event(s), want one", now-events, ReinitAction)
	}
	return nil
}

// duringConfiguration is case 2: killed after the hand-over file was
// written, with the file kept or moved away.
func duringConfiguration(ctx context.Context, src Source, p *labkit.Problems, d map[string]any, keepFile bool) error {
	what := "killed during configuration with the hand-over file kept"
	if !keepFile {
		what = "killed during configuration with the hand-over file moved away"
	}
	if err := src.ResetToEmpty(ctx); err != nil {
		return err
	}
	if err := src.Interrupt(ctx, DuringConfiguration); err != nil {
		return err
	}
	var shares []string
	if !keepFile {
		var err error
		if shares, err = src.MoveHandoverAway(); err != nil {
			return err
		}
		if len(shares) < 3 {
			p.Addf("%s: the hand-over file held %d recovery share(s), want at least three", what, len(shares))
			return nil
		}
		shares = shares[:3]
	}
	before, err := src.HandoverShares()
	if err != nil {
		return err
	}
	if err := completes(ctx, src, p, what, shares); err != nil {
		return err
	}
	// The first administrator's one-time password may follow in stage 4;
	// a second hand-over would show share sets again.
	after, err := src.HandoverShares()
	if err != nil {
		return err
	}
	if !slices.Equal(before.UnsealKey, after.UnsealKey) || !slices.Equal(before.Recovery, after.Recovery) {
		p.Addf("%s: a second hand-over of share sets was written (%d+%d shares, then %d+%d)", what,
			len(before.UnsealKey), len(before.Recovery), len(after.UnsealKey), len(after.Recovery))
	}
	d[fmt.Sprintf("duringConfigurationKeepFile=%t", keepFile)] = len(after.UnsealKey) + len(after.Recovery)
	return nil
}

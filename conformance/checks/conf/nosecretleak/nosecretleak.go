// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package nosecretleak is the conformance scenario conf.no-secret-leak: with
// canary secret files, no canary content appears in the plan and apply
// output, the OpenTofu state, the state volume, the evidence records, the
// audit bucket or the Git working tree; after a first install the shares and
// the one-time password are only in the hand-over file (and were shown on
// the terminal), the one-time password entry is gone from the secret store,
// and plan warns about the hand-over file exactly while it exists.
package nosecretleak

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.no-secret-leak"

// Check is the registration of conf.no-secret-leak.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// Places searched for leaked values.
const (
	PlaceOutput      = "deployer output"
	PlaceTofuState   = "OpenTofu state"
	PlaceStateVolume = "state volume"
	PlaceEvidence    = "evidence records"
	PlaceAudit       = "audit bucket"
	PlaceGitTree     = "Git working tree"
	PlaceServers     = "lab servers"
)

// Source drives the lab.
type Source interface {
	// RunWithCanary runs a deployer command with secret files that carry
	// the canary.
	RunWithCanary(ctx context.Context, canary string, args ...string) (labkit.DeployerResult, error)
	// Search reports, per place, which needles it found. Hand-over files on
	// the state volume are skipped when skipHandover is set.
	Search(ctx context.Context, places []string, needles []string, skipHandover bool) (map[string][]string, error)
	// HandoverSecrets returns the shares and the one-time password lines
	// of the hand-over files; empty when the lab was not installed by this
	// state volume's first install.
	HandoverSecrets() ([]string, error)
	FirstAdminExists(ctx context.Context) (bool, error)
	// RunDocumented runs the documented move of the hand-over file off the
	// state volume.
	confkit.Documented
	// RestoreHandover puts the moved hand-over file back.
	RestoreHandover() error
}

// FormMoveHandover is the documented move of the hand-over file to a
// removable medium.
const FormMoveHandover = "mv state/handover/recovery-shares-*.txt /media/officina-handover/"

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormMoveHandover}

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
	return Evaluate(ctx, src, NewCanary())
}

// NewCanary returns a random canary value.
func NewCanary() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "officina-canary-" + hex.EncodeToString(b)
}

func leaksIn(out labkit.DeployerResult, needles []string) []string {
	var found []string
	s := string(out.Stdout) + string(out.Stderr)
	for _, n := range needles {
		if strings.Contains(s, n) {
			found = append(found, n)
		}
	}
	return found
}

// Evaluate runs plan and apply with the canary and searches every place.
func Evaluate(ctx context.Context, src Source, canary string) (checks.Report, error) {
	var p labkit.Problems
	details := map[string]any{}
	docs := &confkit.Docs{}
	var outputs []labkit.DeployerResult
	for _, cmd := range []string{"plan", "apply"} {
		r, err := src.RunWithCanary(ctx, canary, cmd)
		if err != nil {
			return checks.Report{}, err
		}
		details[cmd+"Exit"] = r.ExitCode
		outputs = append(outputs, r)
	}
	for _, o := range outputs {
		if len(leaksIn(o, []string{canary})) > 0 {
			p.Addf("the canary appears in the %s", PlaceOutput)
			break
		}
	}
	found, err := src.Search(ctx, []string{PlaceTofuState, PlaceStateVolume, PlaceEvidence, PlaceAudit, PlaceGitTree}, []string{canary}, false)
	if err != nil {
		return checks.Report{}, err
	}
	leaks := []string{}
	for place, hits := range found {
		if len(hits) > 0 {
			leaks = append(leaks, place)
		}
	}
	sort.Strings(leaks)
	for _, place := range leaks {
		p.Addf("the canary appears in the %s", place)
	}
	details["canaryFoundIn"] = leaks

	secrets, err := src.HandoverSecrets()
	if err != nil {
		return checks.Report{}, err
	}
	details["firstInstall"] = len(secrets) > 0
	if len(secrets) > 0 {
		hits, err := src.Search(ctx, []string{PlaceServers, PlaceStateVolume, PlaceEvidence, PlaceAudit, PlaceTofuState}, secrets, true)
		if err != nil {
			return checks.Report{}, err
		}
		places := []string{}
		for place, h := range hits {
			if len(h) > 0 {
				places = append(places, place)
			}
		}
		sort.Strings(places)
		for _, place := range places {
			p.Addf("hand-over material appears in the %s", place)
		}
		details["handoverFoundIn"] = places
		exists, err := src.FirstAdminExists(ctx)
		if err != nil {
			return checks.Report{}, err
		}
		if exists {
			p.Addf("kv/officina/handover/first-admin still exists after the install")
		}

		with, err := src.RunWithCanary(ctx, canary, "plan", "--output", "json")
		if err != nil {
			return checks.Report{}, err
		}
		moved, ok, err := docs.Run(ctx, src, FormMoveHandover, confkit.DocsInput{})
		if err != nil {
			return checks.Report{}, err
		}
		if !ok {
			p.Addf("the documented move of the hand-over file exited %d", moved.ExitCode)
		}
		without, err := src.RunWithCanary(ctx, canary, "plan", "--output", "json")
		if rerr := src.RestoreHandover(); err == nil && rerr != nil {
			err = rerr
		}
		if err != nil {
			return checks.Report{}, err
		}
		pw, _ := confkit.ParsePlan(with.Stdout)
		po, _ := confkit.ParsePlan(without.Stdout)
		warnWith, warnWithout := pw.HasWarning("handover.present"), po.HasWarning("handover.present")
		if !warnWith || !strings.Contains(string(with.Stdout), "handover/recovery-shares-") {
			p.Addf("plan with the hand-over file present does not warn handover.present naming its path")
		}
		if warnWithout {
			p.Addf("plan still warns handover.present after the file was moved away")
		}
		if with.ExitCode != without.ExitCode {
			p.Addf("the hand-over warning changed plan's exit status (%d with the file, %d without)", with.ExitCode, without.ExitCode)
		}
		details["handoverWarning"] = map[string]bool{"withFile": warnWith, "withoutFile": warnWithout}
	}
	docs.Into(details)
	return p.Report(details), nil
}

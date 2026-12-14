// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package installtime is the conformance scenario conf.install-time: three
// consecutive fresh installs on three physical servers at the minimum
// profile, each under eight hours from the first plan to the passing smoke
// check.
package installtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.install-time"

// Check is the registration of conf.install-time.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// Installs is the number of consecutive fresh installs.
const Installs = 3

// MaxDuration is the longest one install may take.
const MaxDuration = 8 * time.Hour

// PhysicalProfile is the lab profile of the hardware the install time is
// measured on; the reference profile is accepted as well. The runner skips
// the scenario on the small profile.
const PhysicalProfile = "minimum"

// referenceProfile is the other profile of physical servers.
const referenceProfile = "reference"

// OptionLimit caps each install (a Go duration), for example 30m in a red
// run on a VM lab; the default is MaxDuration.
const OptionLimit = "install-time-limit"

// Source drives the lab.
type Source interface {
	confkit.Commands
	Profile() string
	// Revert resets every server to its snapshot taken after OS installation.
	Revert(ctx context.Context) error
	// Hardware returns the hardware summary of the newest record.
	Hardware(ctx context.Context) ([]map[string]any, error)
	Now() time.Time
	// RunDocumented runs the documented first apply.
	confkit.Documented
}

// FormApply is the documented first apply of a fresh lab.
const FormApply = `officina-bootloader apply --operator "<your name>"`

// DocsCommands are the documented command forms the scenario confirms. The
// documented first apply, which it still runs, is confirmed by
// conf.operator-auth, which runs on every profile; this scenario runs only
// on minimum-profile hardware.
var DocsCommands = []string{}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	limit := MaxDuration
	if v := env.Option(OptionLimit); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return checks.Report{}, fmt.Errorf("%s: %w", OptionLimit, err)
		}
		limit = d
	}
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, limit)
}

// Install is the result of one fresh install.
type Install struct {
	Install         int              `json:"install"`
	PlanExit        int              `json:"planExit"`
	ApplyExit       int              `json:"applyExit"`
	DurationSeconds int              `json:"durationSeconds"`
	Hardware        []map[string]any `json:"hardware"`
}

// Evaluate runs the fresh installs.
func Evaluate(ctx context.Context, src Source, limit time.Duration) (checks.Report, error) {
	var p labkit.Problems
	docs := &confkit.Docs{}
	profile := src.Profile()
	if profile != PhysicalProfile && profile != referenceProfile {
		p.Addf("lab profile %q, want %s or %s", profile, PhysicalProfile, referenceProfile)
	}
	installs := []Install{}
	for i := 1; i <= Installs; i++ {
		if err := src.Revert(ctx); err != nil {
			return checks.Report{}, err
		}
		in := Install{Install: i, Hardware: []map[string]any{}}
		start := src.Now()
		ictx, cancel := context.WithTimeout(ctx, limit)
		plan, err := src.Run(ictx, nil, "plan")
		if err == nil {
			in.PlanExit = plan.ExitCode
			var apply labkit.DeployerResult
			if plan.ExitCode == confkit.ExitOK {
				apply, _, err = docs.Run(ictx, src, FormApply, confkit.DocsInput{})
				in.ApplyExit = apply.ExitCode
			}
		}
		timedOut := errors.Is(ictx.Err(), context.DeadlineExceeded)
		cancel()
		if err != nil && !timedOut {
			return checks.Report{}, err
		}
		d := src.Now().Sub(start)
		in.DurationSeconds = int(d.Seconds())
		if hw, err := src.Hardware(ctx); err == nil && hw != nil {
			in.Hardware = hw
		}
		switch {
		case timedOut:
			p.Addf("install %d did not finish within %s", i, limit)
		case in.PlanExit != confkit.ExitOK || in.ApplyExit != confkit.ExitOK:
			p.Addf("install %d: plan exited %d, apply exited %d; the smoke check did not pass", i, in.PlanExit, in.ApplyExit)
		case d > MaxDuration:
			p.Addf("install %d took %s, want under %s", i, d.Round(time.Minute), MaxDuration)
		}
		installs = append(installs, in)
		if timedOut {
			break
		}
	}
	d := map[string]any{"labProfile": profile, "installs": installs}
	// The apply it runs is the documented form, which conf.operator-auth
	// confirms; this scenario reports the forms it declares only.
	d[confkit.DocsDetail] = []string{}
	_ = docs.Forms()
	return p.Report(d), nil
}

// RunDocumented implements Source.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

// LabSource drives a lab.
type LabSource struct {
	Lab *confkit.Lab
}

// Run runs a deployer command.
func (s *LabSource) Run(ctx context.Context, stdin io.Reader, args ...string) (labkit.DeployerResult, error) {
	return s.Lab.Run(ctx, stdin, args...)
}

// Profile returns the lab profile of the run.
func (s *LabSource) Profile() string { return s.Lab.Env.Lab.Profile }

// Revert reverts every server to the lab's empty snapshot.
func (s *LabSource) Revert(ctx context.Context) error {
	if s.Lab.File.Snapshot == "" {
		return errors.New("the lab file names no snapshot to revert to")
	}
	for _, srv := range s.Lab.Servers() {
		if err := s.Lab.Driver.RevertSnapshot(ctx, srv, s.Lab.File.Snapshot); err != nil {
			return err
		}
	}
	return nil
}

// Hardware reads the hardware summary of the newest stored record.
func (s *LabSource) Hardware(ctx context.Context) ([]map[string]any, error) {
	r, err := s.Lab.Reader(ctx)
	if err != nil {
		return nil, err
	}
	_, rec, err := labkit.NewestRecord(ctx, r, s.Lab.File.Name)
	if err != nil || rec == nil {
		return nil, err
	}
	return rec.Timings.Hardware, nil
}

// Now returns the current time.
func (s *LabSource) Now() time.Time { return time.Now() }

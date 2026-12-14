// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package installduration is the smoke check smoke.install-duration: a fresh
// install takes at most eight hours from the first plan to the end of the
// smoke run.
package installduration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.install-duration"

// Check is the registration of smoke.install-duration.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// MaxDuration is the longest a fresh install may take.
const MaxDuration = 8 * time.Hour

// InstallState is the installation record on the deployer's state volume.
type InstallState struct {
	LabName     string     `json:"labName"`
	FirstPlanAt *time.Time `json:"firstPlanAt,omitempty"`
	InstalledAt *time.Time `json:"installedAt,omitempty"`
}

// Source reads the first-plan time; never from a lab server.
type Source interface {
	// InstallState reads install-state.json, or returns nil without one.
	InstallState(ctx context.Context) (*InstallState, error)
	// NewestRecord returns the newest stored installation record and the
	// number of stored records of the lab.
	NewestRecord(ctx context.Context) (*labkit.EvidenceRecord, int, error)
	Now() time.Time
}

var newSource = func(ctx context.Context, env *checks.Env) (Source, error) {
	s := &LabSource{StateDir: env.Option(labkit.OptionDeployerState), Lab: env.Lab.Name}
	if s.StateDir != "" {
		if st, err := s.InstallState(ctx); err == nil && st != nil {
			return s, nil
		}
	}
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	if s.S3, err = labkit.RoleS3(ctx, env, k, "export-reader", time.Hour); err != nil {
		return nil, err
	}
	return s, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return EvaluateLab(ctx, src, env.Lab)
}

// PartLimit is the part of the check that the profile can exclude: the
// eight-hour limit. The duration is recorded on every profile.
const PartLimit = "limit"

// Evaluate measures the install duration with the limit.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	return EvaluateLab(ctx, src, checks.Lab{})
}

// EvaluateLab measures the install duration; the limit applies unless the
// lab's profile excludes it.
func EvaluateLab(ctx context.Context, src Source, lab checks.Lab) (checks.Report, error) {
	reason, excluded := lab.PartNotApplicable(Name, PartLimit)
	var p labkit.Problems
	end := src.Now()
	var first *time.Time
	fresh := false
	hardware := []map[string]any{}
	st, err := src.InstallState(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if st != nil {
		first, fresh = st.FirstPlanAt, st.InstalledAt == nil
	} else {
		rec, count, err := src.NewestRecord(ctx)
		if err != nil {
			return checks.Report{}, err
		}
		if rec == nil {
			return checks.Report{}, errors.New("no install-state.json on the state volume and no stored installation record")
		}
		first, fresh = rec.Timings.FirstPlanAt, count == 1
		if rec.Timings.Hardware != nil {
			hardware = rec.Timings.Hardware
		}
	}
	details := map[string]any{"freshInstall": fresh, "hardware": hardware, "limitApplies": !excluded}
	if excluded {
		details["notApplicable"] = []checks.NotApplicablePart{{Part: PartLimit, Reason: reason}}
	}
	if first == nil {
		p.Addf("the first-plan time is not recorded")
		return p.Report(details), nil
	}
	d := end.Sub(*first)
	details["firstPlanAt"] = first.UTC().Format(time.RFC3339)
	details["durationSeconds"] = int(d.Seconds())
	if fresh && !excluded && d > MaxDuration {
		p.Addf("the install took %s from the first plan, want at most %s", d.Round(time.Minute), MaxDuration)
	}
	return p.Report(details), nil
}

// LabSource reads the state volume or the evidence bucket.
type LabSource struct {
	StateDir string
	S3       *labkit.S3
	Lab      string
}

// InstallState reads install-state.json from the state directory.
func (s *LabSource) InstallState(context.Context) (*InstallState, error) {
	if s.StateDir == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(s.StateDir, "install-state.json")) //nolint:gosec // the deployer's state directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st InstallState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("install-state.json: %w", err)
	}
	if s.Lab != "" && st.LabName != s.Lab {
		return nil, nil
	}
	return &st, nil
}

// NewestRecord reads the newest stored record and counts the records.
func (s *LabSource) NewestRecord(ctx context.Context) (*labkit.EvidenceRecord, int, error) {
	if s.S3 == nil {
		return nil, 0, nil
	}
	vs, err := s.S3.ListVersions(ctx, labkit.EvidenceBucket, "records/"+s.Lab+"/")
	if err != nil {
		return nil, 0, err
	}
	count := 0
	for _, v := range vs {
		if v.IsLatest && !v.DeleteMarker {
			count++
		}
	}
	_, rec, err := labkit.NewestRecord(ctx, s.S3, s.Lab)
	return rec, count, err
}

// Now returns the end of this smoke run.
func (s *LabSource) Now() time.Time { return time.Now() }

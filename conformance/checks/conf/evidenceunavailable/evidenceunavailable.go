// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package evidenceunavailable is the conformance scenario
// conf.evidence-unavailable: when the object store becomes unreachable at
// the end of apply, apply exits 6 and keeps the record locally; plan, smoke
// and versions leave it pending, and the next apply stores it as uploaded
// late.
package evidenceunavailable

import (
	"context"
	"io"
	"reflect"
	"strings"
	"sync"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// Name is the public name of the scenario.
const Name = "conf.evidence-unavailable"

// Check is the registration of conf.evidence-unavailable.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// DefaultMarker selects the deployer's output line after which the object
// store is blocked: the evidence-record line that announces the upload of
// the run's own record ("evidence record <runId> uploading <key>"), printed
// after the smoke suite and before the upload.
const DefaultMarker = "evidence record"

// Matches reports whether an output line is the marker line: with
// DefaultMarker, only the uploading line of the run's own record (never the
// late upload of an earlier record); with another marker, any line that
// contains it.
func Matches(line, marker string) bool {
	if marker == DefaultMarker {
		return confkit.IsEvidenceUploading(line)
	}
	return strings.Contains(line, marker)
}

// Source drives the lab.
type Source interface {
	confkit.Commands
	// ApplyBlockingAtEnd runs apply and blocks the object store for the
	// deployer host when a line contains the marker; it reports whether it
	// blocked.
	ApplyBlockingAtEnd(ctx context.Context, marker string) (labkit.DeployerResult, bool, error)
	UnblockStore(ctx context.Context) error
	Pending() ([]string, error)
	RecordKeys(ctx context.Context) ([]string, error)
	// StoredRecord reads the stored record whose key holds the run ID.
	StoredRecord(ctx context.Context, runID string) (*confkit.RecordInfo, error)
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
	return Evaluate(ctx, src, DefaultMarker)
}

// Evaluate runs the blocked apply, the read-only commands and the next apply.
func Evaluate(ctx context.Context, src Source, marker string) (checks.Report, error) {
	var p labkit.Problems
	before, err := src.Pending()
	if err != nil {
		return checks.Report{}, err
	}
	res, blocked, err := src.ApplyBlockingAtEnd(ctx, marker)
	if uerr := src.UnblockStore(ctx); err == nil && uerr != nil {
		err = uerr
	}
	if err != nil {
		return checks.Report{}, err
	}
	if !blocked {
		p.Addf("apply printed no line with %q; the object store was not blocked at its end", marker)
	}
	if res.ExitCode != confkit.ExitEvidence {
		p.Addf("apply with the object store unreachable exited %d, want 6", res.ExitCode)
	}
	pending, err := src.Pending()
	if err != nil {
		return checks.Report{}, err
	}
	var kept []string
	for _, f := range pending {
		if !contains(before, f) {
			kept = append(kept, f)
		}
	}
	if len(kept) != 1 {
		p.Addf("%d new pending records after the failed upload, want 1", len(kept))
		return p.Report(map[string]any{"applyExit": res.ExitCode, "pending": pending}), nil
	}
	runID := strings.TrimSuffix(kept[0], ".json")

	keys, err := src.RecordKeys(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	readOnly := map[string]int{}
	for _, cmd := range []string{"plan", "smoke", "versions"} {
		r, err := src.Run(ctx, nil, cmd)
		if err != nil {
			return checks.Report{}, err
		}
		readOnly[cmd] = r.ExitCode
		now, err := src.Pending()
		if err != nil {
			return checks.Report{}, err
		}
		if !contains(now, kept[0]) {
			p.Addf("%s uploaded or removed the pending record", cmd)
		}
		after, err := src.RecordKeys(ctx)
		if err != nil {
			return checks.Report{}, err
		}
		if !reflect.DeepEqual(keys, after) {
			p.Addf("%s wrote under records/", cmd)
			keys = after
		}
	}

	next, err := src.Run(ctx, nil, "apply")
	if err != nil {
		return checks.Report{}, err
	}
	rec, err := src.StoredRecord(ctx, runID)
	if err != nil {
		return checks.Report{}, err
	}
	late := rec != nil && rec.UploadedLate
	if !late {
		p.Addf("the next apply (exit %d) did not store record %s with uploadedLate: true", next.ExitCode, runID)
	}
	return p.Report(map[string]any{
		"applyExit": res.ExitCode, "pendingRunId": runID, "readOnlyExits": readOnly,
		"nextApplyExit": next.ExitCode, "uploadedLate": late,
	}), nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// LabSource drives a lab.
type LabSource struct {
	Lab *confkit.Lab
}

// Run runs a deployer command.
func (s *LabSource) Run(ctx context.Context, stdin io.Reader, args ...string) (labkit.DeployerResult, error) {
	return s.Lab.Run(ctx, stdin, args...)
}

func (s *LabSource) storeHost() string { return "s3." + s.Lab.File.DNSZone }

// ApplyBlockingAtEnd runs apply and blocks the object store when the
// marker line appears.
func (s *LabSource) ApplyBlockingAtEnd(ctx context.Context, marker string) (labkit.DeployerResult, bool, error) {
	var once sync.Once
	blocked := false
	var blockErr error
	res, err := s.Lab.Deployer.RunStream(ctx, append([]string{"apply"}, s.Lab.Operator...), nil, func(line string) {
		if Matches(line, marker) {
			once.Do(func() {
				blockErr = s.Lab.Driver.BlockEgress(ctx, driver.DeployerHost, s.storeHost())
				blocked = blockErr == nil
			})
		}
	})
	if err == nil {
		err = blockErr
	}
	return res, blocked, err
}

// UnblockStore removes the block.
func (s *LabSource) UnblockStore(ctx context.Context) error {
	return s.Lab.Driver.UnblockEgress(context.WithoutCancel(ctx), driver.DeployerHost, s.storeHost())
}

// Pending lists the pending records.
func (s *LabSource) Pending() ([]string, error) { return confkit.PendingRecords(s.Lab.StateDir()) }

// RecordKeys lists the lab's stored record keys.
func (s *LabSource) RecordKeys(ctx context.Context) ([]string, error) {
	r, err := s.Lab.Reader(ctx)
	if err != nil {
		return nil, err
	}
	return r.ListKeys(ctx, labkit.EvidenceBucket, "records/"+s.Lab.File.Name+"/")
}

// StoredRecord reads the stored record of a run.
func (s *LabSource) StoredRecord(ctx context.Context, runID string) (*confkit.RecordInfo, error) {
	r, err := s.Lab.Reader(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := r.ListKeys(ctx, labkit.EvidenceBucket, "records/"+s.Lab.File.Name+"/")
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if strings.HasSuffix(k, "/"+runID+".json") {
			obj, err := r.Get(ctx, labkit.EvidenceBucket, k, "")
			if err != nil {
				return nil, err
			}
			return confkit.ParseRecord(k, obj.Body)
		}
	}
	return nil, nil
}

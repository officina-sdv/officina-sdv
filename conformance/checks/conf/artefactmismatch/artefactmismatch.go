// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package artefactmismatch is the conformance scenario conf.artefact-mismatch:
// a lock entry with a wrong digest, and a lock entry for an image that is
// not mirrored while its upstream registry is blocked, each make apply stop
// with exit 8 naming the artefact before any workload uses it, with no
// fallback, and leave an aborted evidence record.
package artefactmismatch

import (
	"bytes"
	"context"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// Name is the public name of the scenario.
const Name = "conf.artefact-mismatch"

// Check is the registration of conf.artefact-mismatch.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// Options naming the test branches the maintainer prepares.
const (
	// OptionWrongDigestRevision is a commit whose lock points an entry at a wrong digest.
	OptionWrongDigestRevision = "artefact-mismatch-revision"
	// OptionWrongDigestArtefact is the image repository of that entry.
	OptionWrongDigestArtefact = "artefact-mismatch-artefact"
	// OptionUnmirroredRevision is a commit whose lock adds an image that is not mirrored.
	OptionUnmirroredRevision = "artefact-unmirrored-revision"
	// OptionUnmirroredArtefact is the image repository of that entry.
	OptionUnmirroredArtefact = "artefact-unmirrored-artefact"
	// OptionUnmirroredRegistry is the upstream registry host blocked for the deployer.
	OptionUnmirroredRegistry = "artefact-unmirrored-registry"
)

// Case is one broken lock.
type Case struct {
	Name          string
	Revision      string
	Artefact      string
	BlockRegistry string
}

// Source drives the lab.
type Source interface {
	Apply(ctx context.Context, c Case) (labkit.DeployerResult, error)
	NewestRecord(ctx context.Context, since time.Time) (*confkit.RecordInfo, error)
	PodsUsing(ctx context.Context, artefact string) ([]string, error)
	Now() time.Time
}

// Cases reads the two cases from the run's options.
func Cases(env *checks.Env) ([]Case, error) {
	need := func(o string) (string, error) {
		v := env.Option(o)
		if v == "" {
			return "", confkit.MissingOption(o)
		}
		return v, nil
	}
	var vals [5]string
	for i, o := range []string{OptionWrongDigestRevision, OptionWrongDigestArtefact, OptionUnmirroredRevision, OptionUnmirroredArtefact, OptionUnmirroredRegistry} {
		v, err := need(o)
		if err != nil {
			return nil, err
		}
		vals[i] = v
	}
	return []Case{
		{Name: "wrong digest", Revision: vals[0], Artefact: vals[1]},
		{Name: "unmirrored image, upstream blocked", Revision: vals[2], Artefact: vals[3], BlockRegistry: vals[4]},
	}, nil
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	cases, err := Cases(env)
	if err != nil {
		return checks.Report{}, err
	}
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, cases)
}

// Result is the result of one case.
type Result struct {
	Case          string              `json:"case"`
	ExitCode      int                 `json:"exitCode"`
	ArtefactNamed bool                `json:"artefactNamed"`
	PodsUsing     []string            `json:"podsUsing"`
	Record        *confkit.RecordInfo `json:"record"`
}

// Evaluate runs apply for every case and applies the pass rules.
func Evaluate(ctx context.Context, src Source, cases []Case) (checks.Report, error) {
	var p labkit.Problems
	results := []Result{}
	for _, c := range cases {
		start := src.Now()
		res, err := src.Apply(ctx, c)
		if err != nil {
			return checks.Report{}, err
		}
		r := Result{Case: c.Name, ExitCode: res.ExitCode, ArtefactNamed: bytes.Contains(append(res.Stdout, res.Stderr...), []byte(c.Artefact))}
		if r.PodsUsing, err = src.PodsUsing(ctx, c.Artefact); err != nil {
			return checks.Report{}, err
		}
		if r.Record, err = src.NewestRecord(ctx, start); err != nil {
			return checks.Report{}, err
		}
		if r.ExitCode != confkit.ExitArtefact {
			p.Addf("%s: apply exited %d, want 8", c.Name, r.ExitCode)
		}
		if !r.ArtefactNamed {
			p.Addf("%s: the output does not name %s", c.Name, c.Artefact)
		}
		if len(r.PodsUsing) > 0 {
			p.Addf("%s: workloads use %s: %v", c.Name, c.Artefact, r.PodsUsing)
		}
		if !r.Record.Aborted(3, confkit.ExitArtefact, c.Artefact) {
			p.Addf("%s: no aborted evidence record with stage 3, exit 8, smoke fail and a reason naming %s", c.Name, c.Artefact)
		}
		if r.PodsUsing == nil {
			r.PodsUsing = []string{}
		}
		results = append(results, r)
	}
	return p.Report(map[string]any{"cases": results}), nil
}

// LabSource drives a lab.
type LabSource struct {
	Lab *confkit.Lab
	// last is the result of the latest apply, whose evidence-record lines
	// name its record.
	last labkit.DeployerResult
}

// Apply runs apply at the case's revision, with the upstream registry
// blocked for the deployer host when the case says so.
func (s *LabSource) Apply(ctx context.Context, c Case) (labkit.DeployerResult, error) {
	lab, done, err := s.Lab.WithRevision(c.Revision)
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	defer done()
	if c.BlockRegistry != "" {
		if err := s.Lab.Driver.BlockEgress(ctx, driver.DeployerHost, c.BlockRegistry); err != nil {
			return labkit.DeployerResult{}, err
		}
		defer func() {
			_ = s.Lab.Driver.UnblockEgress(context.WithoutCancel(ctx), driver.DeployerHost, c.BlockRegistry)
		}()
	}
	res, err := lab.Run(ctx, nil, "apply")
	s.last = res
	return res, err
}

// NewestRecord returns the record of the apply: the one its evidence-record
// lines name, else the newest started since.
func (s *LabSource) NewestRecord(ctx context.Context, since time.Time) (*confkit.RecordInfo, error) {
	return s.Lab.RunRecord(ctx, s.last, since)
}

// PodsUsing lists the pods running the artefact.
func (s *LabSource) PodsUsing(ctx context.Context, artefact string) ([]string, error) {
	return s.Lab.PodsUsing(ctx, artefact)
}

// Now returns the current time.
func (s *LabSource) Now() time.Time { return time.Now() }

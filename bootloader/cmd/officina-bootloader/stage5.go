// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/replan"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/signatures"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/versions"
)

// stage5Slot is the place of the production stage 5 in a stage list; apply
// replaces it with the stage built from its session.
type stage5Slot struct{}

func (stage5Slot) Number() int  { return 5 }
func (stage5Slot) Name() string { return "smoke and evidence" }
func (stage5Slot) Run(context.Context, *stages.RunContext) error {
	return errors.New("stage 5 is not wired to a run")
}

// evidenceDoc is the evidence object of apply's JSON output.
type evidenceDoc struct {
	RunID       string `json:"runId"`
	State       string `json:"state"`
	Key         string `json:"key,omitempty"`
	PendingPath string `json:"pendingPath,omitempty"`
}

// noRegistryReader is what stage 5 says when the run has no registry
// reader. Only the promotion of stage 3 can create one, while it holds the
// registry admin account; a later stage does not obtain that account again.
const noRegistryReader = "warning smoke.registry-reader: this run has no read-only registry account (stage 3, which creates it, " +
	"did not run in this command, or the registry refused it); smoke.image-scan and smoke.signatures report the registry " +
	"as not available for this run; an apply that runs stage 3 creates one."

// sessionStage5 is stage 5 of one apply run.
type sessionStage5 struct {
	s         *session
	startedAt time.Time
}

func (sessionStage5) Number() int  { return 5 }
func (sessionStage5) Name() string { return "smoke and evidence" }

// Run runs the smoke suite and stores the completed record with the stage
// timings of the run.
func (p sessionStage5) Run(ctx context.Context, rc *stages.RunContext) error {
	s := p.s
	var outcome smokeOutcome
	st := &stages.Stage5{
		Smoke: func(ctx context.Context) (bool, error) {
			if s.d.runSmoke == nil {
				return false, errors.New("no smoke suite in this build")
			}
			var err error
			in := s.smokeInput(ctx)
			in.InApply = true
			for _, t := range rc.Timings() {
				if t.Name == stages.Stage3Name {
					in.Stage3StartedAt = t.StartedAt
				}
			}
			if in.RegistryReader == "" {
				_, _ = fmt.Fprintln(s.d.stderr, noRegistryReader)
			}
			outcome, err = s.d.runSmoke(ctx, in)
			return outcome.Passed, err
		},
		Record: func(ctx context.Context, passed bool) (bool, error) {
			exit := exitOK
			if !passed {
				exit = exitSmokeOrDeviation
			}
			rec, err := s.buildRecord(ctx, p.startedAt, rc.Timings(), outcome, evidence.Outcome{
				Result: evidence.ResultCompleted, StageReached: stages.LastStage, ExitCode: exit,
			})
			if err != nil {
				return false, err
			}
			err = s.storeBuilt(ctx, p.startedAt, rec)
			var pe *evidence.PendingError
			if errors.As(err, &pe) {
				return false, nil
			}
			return err == nil, err
		},
		MarkInstalled: func(context.Context) error {
			return stages.NewInstallStateStore(s.d.stateDir, s.d.now).MarkInstalled(s.cfg.Lab.Name)
		},
		Flush: func(ctx context.Context) error {
			s.spoolEvents()
			return s.raiseSpooledAlerts(ctx)
		},
	}
	return st.Run(ctx, rc)
}

// smokeInput is what the smoke suite of this run needs.
func (s *session) smokeInput(ctx context.Context) smokeInput {
	in := smokeInput{Config: s.cfg, Kube: s.kube, RunID: s.runID, ConfigPath: filepath.Join(s.d.fsRoot, s.g.config),
		CAFile: filepath.Join(s.d.fsRoot, s.cfg.CertificateAuthority.Certificate), RegistryReader: s.registryReader,
		Plan: s.smokePlan, Versions: s.smokeVersions, StateDir: s.d.stateDir}
	if s.d.cluster != nil {
		in.Kubeconfig = s.d.cluster.kubeconfig(ctx)
	}
	if s.d.operatorToken != nil {
		in.OperatorToken = s.d.operatorToken.token
	}
	if path, err := s.writeRecordHeader(ctx); err == nil {
		in.RecordHeader = path
	}
	return in
}

// writeRecordHeader writes the signing key of this run's evidence record
// header, as buildRecord puts it there, into the run directory for
// smoke.signatures; it returns the file's path. A run without the key
// writes nothing.
func (s *session) writeRecordHeader(ctx context.Context) (string, error) {
	pub, err := s.signingKeyPEM(ctx)
	if err != nil || pub == "" {
		return "", errors.New("no signing key for this run")
	}
	fp, err := openbao.KeyFingerprint(pub)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(signatures.Header{SigningPublicKey: pub, SigningKeyFingerprint: fp})
	if err != nil {
		return "", err
	}
	dir := filepath.Join(runRoot, s.runID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "record-header.json")
	return path, os.WriteFile(path, data, 0o600)
}

// smokePlan is the plan command's plan of the lab, counted as smoke.replan
// counts the plan command's output.
func (s *session) smokePlan(ctx context.Context) (replan.Summary, error) {
	p, err := s.makePlan(ctx)
	if err != nil {
		return replan.Summary{}, err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return replan.Summary{}, err
	}
	return replan.ParsePlan(data)
}

// smokeVersions is the versions command's component manifest, in the form
// smoke.versions reads from that command's output.
func (s *session) smokeVersions(ctx context.Context) (versions.Manifest, error) {
	pub, err := s.signingKeyPEM(ctx)
	if err != nil {
		return versions.Manifest{}, err
	}
	m, err := s.manifest(ctx, pub)
	if err != nil {
		return versions.Manifest{}, err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return versions.Manifest{}, err
	}
	var out versions.Manifest
	if err := json.Unmarshal(data, &out); err != nil {
		return versions.Manifest{}, err
	}
	return out, nil
}

// withStage5 replaces the stage-5 slot of a stage list with this run's
// stage 5.
func (s *session) withStage5(ss []stages.Stage, startedAt time.Time) []stages.Stage {
	out := make([]stages.Stage, len(ss))
	for i, st := range ss {
		if _, ok := st.(stage5Slot); ok {
			out[i] = sessionStage5{s: s, startedAt: startedAt}
			continue
		}
		out[i] = st
	}
	return out
}

// printHandoverWarnings prints a handover.present warning on standard error
// for every hand-over file left on the state volume.
func (s *session) printHandoverWarnings() {
	ws, err := preflight.HandoverWarnings(s.d.stateDir)
	if err != nil {
		return
	}
	for _, w := range ws {
		_, _ = fmt.Fprintf(s.d.stderr, "warning %s: %s\n", w.Name, w.Message)
	}
}

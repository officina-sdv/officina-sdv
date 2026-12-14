// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/faults"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// maxOutcomeReason is the longest outcome reason of an evidence record.
const maxOutcomeReason = evidence.MaxReason

// applyDocument is the JSON output of apply: the run's plan and the changes
// it made.
type applyDocument struct {
	*planner.Plan
	Applied  stages.Applied `json:"applied"`
	Evidence *evidenceDoc   `json:"evidence,omitempty"`
}

// runApply is the apply command: the same plan first, refused on any blocker,
// then the registered stages in order under the run lock.
func runApply(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
	s, err := startSession(ctx, d, g, self, "apply")
	if err != nil {
		return err
	}
	var p *planner.Plan
	res := stages.Result{Applied: stages.Applied{Infrastructure: []planner.InfraChange{}, GitOps: []planner.GitOpsChange{}}}
	err = s.withLock(ctx, func(ctx context.Context) error {
		var err error
		if p, err = s.makePlan(ctx); err != nil {
			return err
		}
		if len(p.ApplyBlockers) > 0 {
			return &exitError{code: exitEnvironment, name: "apply-blocked",
				msg: fmt.Sprintf("apply refused: %d apply blocker(s), see the plan", len(p.ApplyBlockers))}
		}
		ss := s.d.applyStages
		if ss == nil {
			if ss, err = productionStages(s); err != nil {
				return &exitError{code: exitInternal, name: "internal", msg: err.Error()}
			}
		}
		startedAt := s.d.now()
		reg, err := stages.NewRegistry(s.withStage5(ss, startedAt)...)
		if err != nil {
			return &exitError{code: exitInternal, name: "internal", msg: err.Error()}
		}
		reg.Now = s.d.now
		reg.OnStage = func(n int) {
			// A stage may start long after the session took its client.
			s.refreshKube(ctx)
			s.faults.Reach(faults.Stage(n))
		}
		// Records an earlier apply could not store go first, marked late.
		s.uploadLateRecords(ctx)
		// So does the repair of what a killed run left in the lab.
		s.recoverLeftBehind(ctx)
		res, err = reg.Run(ctx, p)
		// A stage 5 that ended with exit 5 or 6 has written its completed
		// record; any other stop after stage 1 started leaves an aborted one.
		if err != nil && res.StageReached >= 1 && !stages.RecordWritten(err) {
			// An interrupted run still keeps its record.
			recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			defer cancel()
			if werr := s.storeAbortedRecord(recCtx, startedAt, res, err); werr != nil {
				var pe *evidence.PendingError
				if !errors.As(werr, &pe) {
					_, _ = fmt.Fprintf(s.d.stderr, "officina-bootloader: the aborted evidence record could not be kept: %v\n", werr)
				}
			}
		}
		return err
	})
	wrote := false
	if p != nil {
		if werr := writeApply(s.d.stdout, g.output, p, res.Applied, s.evidence); werr != nil {
			return &exitError{code: exitInternal, name: "output", msg: werr.Error()}
		}
		wrote = true
	}
	// The plan carried the hand-over warning at the start; it is repeated
	// at the end while a file is left.
	s.printHandoverWarnings()
	if err == nil {
		return nil
	}
	err = asExit(err, "apply-failed")
	var ee *exitError
	if errors.As(err, &ee) && wrote && g.output == "json" {
		ee.quiet = true
	}
	return err
}

// writeApply prints the plan and the applied changes.
func writeApply(w io.Writer, format string, p *planner.Plan, applied stages.Applied, ev *evidenceDoc) error {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(applyDocument{Plan: p, Applied: applied, Evidence: ev})
	}
	if err := writePlan(w, format, p); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "applied %d change(s)\n", len(applied.Infrastructure)+len(applied.GitOps))
	for _, c := range applied.Infrastructure {
		fmt.Fprintf(&b, "  applied %-7s %s %s\n", c.Action, c.Stage, c.Resource)
	}
	for _, c := range applied.GitOps {
		fmt.Fprintf(&b, "  applied %-7s %s %s\n", c.Action, c.Application, c.Resource)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// storeAbortedRecord builds the InstallEvidenceRecord of a run that stopped
// after stage 1 started and stores it in the evidence bucket, or keeps it as
// a pending-upload file on the state volume, which the next apply that
// reaches the bucket stores.
func (s *session) storeAbortedRecord(ctx context.Context, startedAt time.Time, res stages.Result, cause error) error {
	reason := cause.Error()
	var nir *stages.NotInReleaseError
	if !errors.As(cause, &nir) {
		reason = fmt.Sprintf("stage %d failed: %s", res.StageReached, reason)
	}
	if len(reason) > maxOutcomeReason {
		reason = reason[:maxOutcomeReason]
	}
	rec, err := s.buildRecord(ctx, startedAt, res.Timings, smokeOutcome{}, evidence.Outcome{
		Result: evidence.ResultAborted, StageReached: res.StageReached, ExitCode: exitCode(cause), Reason: reason,
	})
	if err != nil {
		return err
	}
	return s.storeBuilt(ctx, startedAt, rec)
}

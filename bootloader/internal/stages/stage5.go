// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"errors"
	"fmt"
)

// Exit statuses of stage 5.
const (
	exitSmokeFailed     = 5
	exitEvidencePending = 6
)

// Stage5 runs the smoke suite, stores the run's completed evidence record,
// marks a passing lab installed and flushes the audit and alert spools. It
// never disables the secret store's file audit device. The run lock is
// released by the command that holds it.
type Stage5 struct {
	// Smoke runs the smoke suite and reports whether every check passed.
	Smoke func(ctx context.Context) (passed bool, err error)
	// Record builds and stores the completed record with the smoke result;
	// stored is false when the record is kept as a pending-upload file.
	Record func(ctx context.Context, passed bool) (stored bool, err error)
	// MarkInstalled records the lab as installed (install-state.json).
	MarkInstalled func(ctx context.Context) error
	// Flush uploads the spooled audit events and raises spooled alerts.
	Flush func(ctx context.Context) error
}

// Number implements Stage.
func (*Stage5) Number() int { return 5 }

// Name implements Stage.
func (*Stage5) Name() string { return "smoke and evidence" }

// RecordError is the end of a stage 5 whose completed record was written
// (stored or pending): apply writes no aborted record for it.
type RecordError struct {
	Code int
	Msg  string
}

func (e *RecordError) Error() string { return e.Msg }

// ExitCode implements the exit status.
func (e *RecordError) ExitCode() int { return e.Code }

// RecordWritten reports whether a run error comes from a stage 5 that
// already wrote its completed record.
func RecordWritten(err error) bool {
	var re *RecordError
	return errors.As(err, &re)
}

// Run implements Stage.
func (s *Stage5) Run(ctx context.Context, _ *RunContext) error {
	if s.Smoke == nil || s.Record == nil || s.MarkInstalled == nil || s.Flush == nil {
		return errors.New("stage 5: a step is missing")
	}
	passed, err := s.Smoke(ctx)
	if err != nil {
		return fmt.Errorf("smoke suite: %w", err)
	}
	stored, rerr := s.Record(ctx, passed)
	if rerr == nil && passed {
		if err := s.MarkInstalled(ctx); err != nil {
			return fmt.Errorf("mark the lab installed: %w", err)
		}
	}
	ferr := s.Flush(ctx)
	switch {
	case rerr != nil:
		return fmt.Errorf("evidence record: %w", rerr)
	case ferr != nil:
		// The record is written; the spools stay for the next run.
		return &RecordError{Code: exitInternal, Msg: "flush the audit and alert spools: " + ferr.Error()}
	case !passed:
		return &RecordError{Code: exitSmokeFailed, Msg: "smoke check failed; the evidence record holds the result"}
	case !stored:
		return &RecordError{Code: exitEvidencePending, Msg: "evidence record not stored; kept as a pending-upload file"}
	}
	return nil
}

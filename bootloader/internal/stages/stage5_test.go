// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// stage5World records the order of stage 5's steps.
type stage5World struct {
	events   []string
	passed   bool
	smokeErr error
	stored   bool
	storeErr error
}

func (w *stage5World) stage() *stages.Stage5 {
	return &stages.Stage5{
		Smoke: func(context.Context) (bool, error) {
			w.events = append(w.events, "smoke")
			return w.passed, w.smokeErr
		},
		Record: func(_ context.Context, passed bool) (bool, error) {
			if passed {
				w.events = append(w.events, "record:pass")
			} else {
				w.events = append(w.events, "record:fail")
			}
			return w.stored, w.storeErr
		},
		MarkInstalled: func(context.Context) error {
			w.events = append(w.events, "installed")
			return nil
		},
		Flush: func(context.Context) error {
			w.events = append(w.events, "flush")
			return nil
		},
	}
}

func stage5Exit(err error) int {
	var ex interface{ ExitCode() int }
	if errors.As(err, &ex) {
		return ex.ExitCode()
	}
	return -1
}

func TestStage5Registration(t *testing.T) {
	s := (&stage5World{}).stage()
	if s.Number() != 5 || s.Name() == "" {
		t.Errorf("stage %d %q", s.Number(), s.Name())
	}
}

func TestStage5PassingSmoke(t *testing.T) {
	w := &stage5World{passed: true, stored: true}
	if err := w.stage().Run(context.Background(), &stages.RunContext{}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"smoke", "record:pass", "installed", "flush"}; !slices.Equal(w.events, want) {
		t.Errorf("steps %v, want %v", w.events, want)
	}
}

// A failing smoke suite still stores its record, marks nothing installed
// and exits 5; the record is written, so apply writes no aborted record.
func TestStage5FailingSmoke(t *testing.T) {
	w := &stage5World{passed: false, stored: true}
	err := w.stage().Run(context.Background(), &stages.RunContext{})
	if stage5Exit(err) != 5 || !stages.RecordWritten(err) {
		t.Fatalf("error %v (exit %d, record written %t), want exit 5 with the record written", err, stage5Exit(err), stages.RecordWritten(err))
	}
	if want := []string{"smoke", "record:fail", "flush"}; !slices.Equal(w.events, want) {
		t.Errorf("steps %v, want %v", w.events, want)
	}
}

// A record that could not be stored is kept pending: exit 6, and the lab is
// still marked installed when the smoke suite passed.
func TestStage5RecordPending(t *testing.T) {
	w := &stage5World{passed: true, stored: false}
	err := w.stage().Run(context.Background(), &stages.RunContext{})
	if stage5Exit(err) != 6 || !stages.RecordWritten(err) {
		t.Fatalf("error %v (exit %d), want exit 6 with the record written", err, stage5Exit(err))
	}
	if want := []string{"smoke", "record:pass", "installed", "flush"}; !slices.Equal(w.events, want) {
		t.Errorf("steps %v, want %v", w.events, want)
	}
}

// When the smoke suite fails and the record stays pending, the smoke
// failure decides the exit status.
func TestStage5FailingSmokeAndPendingRecord(t *testing.T) {
	w := &stage5World{passed: false, stored: false}
	err := w.stage().Run(context.Background(), &stages.RunContext{})
	if stage5Exit(err) != 5 || !stages.RecordWritten(err) {
		t.Fatalf("error %v (exit %d), want exit 5", err, stage5Exit(err))
	}
}

// A smoke suite that cannot run, or a record that cannot be built, stops
// the stage without a record: apply then writes its aborted record.
func TestStage5StepErrors(t *testing.T) {
	w := &stage5World{smokeErr: errors.New("cluster unreachable")}
	err := w.stage().Run(context.Background(), &stages.RunContext{})
	if err == nil || stages.RecordWritten(err) || slices.Contains(w.events, "installed") {
		t.Errorf("smoke error: %v, record written %t, steps %v", err, stages.RecordWritten(err), w.events)
	}
	w = &stage5World{passed: true, storeErr: errors.New("record does not validate")}
	err = w.stage().Run(context.Background(), &stages.RunContext{})
	if err == nil || stages.RecordWritten(err) || slices.Contains(w.events, "installed") {
		t.Errorf("record error: %v, record written %t, steps %v", err, stages.RecordWritten(err), w.events)
	}
	if !slices.Contains(w.events, "flush") {
		t.Errorf("spools not flushed after a record error: %v", w.events)
	}
}

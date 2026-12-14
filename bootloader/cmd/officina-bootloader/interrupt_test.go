// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// waitingStage is a stage that runs until its context ends.
type waitingStage struct {
	// started is called once the stage runs.
	started func()
	// ended receives how the stage's context ended; cleaned receives whether
	// a detached clean-up could still work afterwards.
	ended   chan error
	cleaned chan error
}

func (waitingStage) Number() int  { return 1 }
func (waitingStage) Name() string { return "stage1" }

func (s waitingStage) Run(ctx context.Context, _ *stages.RunContext) error {
	s.started()
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		s.ended <- nil
		return errors.New("the stage was not interrupted")
	}
	s.ended <- ctx.Err()
	// What the registry admin's end of use does: work on a context that no
	// longer follows the interrupted one.
	s.cleaned <- context.WithoutCancel(ctx).Err()
	return ctx.Err()
}

func newWaitingStage(started func()) waitingStage {
	return waitingStage{started: started, ended: make(chan error, 1), cleaned: make(chan error, 1)}
}

func (e *labEnv) requireInterrupted(st waitingStage, r result) {
	e.t.Helper()
	if err := <-st.ended; !errors.Is(err, context.Canceled) {
		e.t.Fatalf("the stage's context ended with %v, want the cancellation of an interrupt", err)
	}
	if err := <-st.cleaned; err != nil {
		e.t.Errorf("the detached clean-up context: %v", err)
	}
	if r.code == exitOK || !strings.Contains(r.stderr, "canceled") {
		e.t.Errorf("exit %d; stderr %s", r.code, r.stderr)
	}
	// The interrupted run released the run lock and kept its events.
	e.requireLocksReleased()
}

// A request to stop reaches the running command as the end of its context,
// so that the stages clean up and the run lock is released.
func TestInterruptCancelsTheRun(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	stop := make(chan struct{})
	st := newWaitingStage(func() { close(stop) })
	var out, errOut bytes.Buffer
	d := e.deps(&out, &errOut)
	d.applyStages = []stages.Stage{st}
	d.interrupt = func(parent context.Context) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(parent)
		go func() {
			<-stop
			cancel()
		}()
		return ctx, cancel
	}
	code := run([]string{"apply", "--config", "/etc/officina/lab.yaml"}, d)
	e.requireInterrupted(st, result{code: code, stdout: out.String(), stderr: errOut.String()})
}

// SIGTERM (a container stop) and SIGINT (Ctrl-C) are such requests.
func TestSignalsInterruptTheRun(t *testing.T) {
	repoLayout(t)
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(sig.String(), func(t *testing.T) {
			// The test binary itself must survive a deployer that does not
			// handle the signal.
			guard := make(chan os.Signal, 1)
			signal.Notify(guard, sig)
			defer signal.Stop(guard)

			e := newLabEnv(t, "zero-change", false)
			st := newWaitingStage(func() {
				if err := syscall.Kill(os.Getpid(), sig); err != nil {
					t.Error(err)
				}
			})
			r := e.runApply([]stages.Stage{st})
			e.requireInterrupted(st, r)
		})
	}
}

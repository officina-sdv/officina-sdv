// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package concurrent is the conformance scenario conf.concurrent: while an
// apply runs, a second apply and a plan are refused with exit 7 at once,
// without waiting for the lock and without changing anything.
package concurrent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.concurrent"

// Check is the registration of conf.concurrent.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// MaxRefusalTime is how long a refused run may take: it must not wait for
// the lock.
const MaxRefusalTime = 2 * time.Minute

// Source drives the lab.
type Source interface {
	confkit.Commands
	// WaitLocked waits until a run holds the deployer's run lock.
	WaitLocked(ctx context.Context, timeout time.Duration) error
	Now() time.Time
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
	return Evaluate(ctx, src)
}

// Attempt is one refused run.
type Attempt struct {
	Command         string  `json:"command"`
	ExitCode        int     `json:"exitCode"`
	DurationSeconds float64 `json:"durationSeconds"`
}

type outcome struct {
	res labkit.DeployerResult
	err error
}

// Evaluate starts an apply and, while it holds the lock, a second apply and
// a plan.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	first := make(chan outcome, 1)
	go func() {
		r, err := src.Run(ctx, nil, "apply")
		first <- outcome{r, err}
	}()
	if err := src.WaitLocked(ctx, 10*time.Minute); err != nil {
		o := <-first
		return checks.Report{}, errors.Join(err, o.err)
	}
	attempts := []Attempt{}
	for _, cmd := range []string{"apply", "plan"} {
		start := src.Now()
		r, err := src.Run(ctx, nil, cmd)
		if err != nil {
			<-first
			return checks.Report{}, err
		}
		a := Attempt{Command: cmd, ExitCode: r.ExitCode, DurationSeconds: src.Now().Sub(start).Seconds()}
		if r.ExitCode != confkit.ExitLocked {
			p.Addf("%s during an apply exited %d, want 7", cmd, r.ExitCode)
		}
		if a.DurationSeconds > MaxRefusalTime.Seconds() {
			p.Addf("%s during an apply took %.0f s: it waited instead of being refused", cmd, a.DurationSeconds)
		}
		attempts = append(attempts, a)
	}
	o := <-first
	if o.err != nil {
		return checks.Report{}, o.err
	}
	if o.res.ExitCode == confkit.ExitLocked {
		p.Addf("the first apply was itself refused with exit 7")
	}
	return p.Report(map[string]any{"firstApplyExit": o.res.ExitCode, "refused": attempts}), nil
}

// LabSource drives a lab.
type LabSource struct {
	Lab *confkit.Lab
}

// Run runs a deployer command.
func (s *LabSource) Run(ctx context.Context, stdin io.Reader, args ...string) (labkit.DeployerResult, error) {
	return s.Lab.Run(ctx, stdin, args...)
}

// Now returns the current time.
func (s *LabSource) Now() time.Time { return time.Now() }

// WaitLocked polls the run lock file on the state volume until another
// process holds its exclusive lock.
func (s *LabSource) WaitLocked(ctx context.Context, timeout time.Duration) error {
	return WaitFileLocked(ctx, filepath.Join(s.Lab.StateDir(), "run.lock"), timeout, time.Second)
}

// WaitFileLocked waits until a non-blocking exclusive lock on the file fails
// because another process holds it.
func WaitFileLocked(ctx context.Context, path string, timeout, interval time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if locked, err := fileLocked(path); err != nil {
			return err
		} else if locked {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("no run took the run lock")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func fileLocked(path string) (bool, error) {
	f, err := os.Open(path) //nolint:gosec // the deployer's run lock
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) //nolint:gosec // a file descriptor fits an int
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // a file descriptor fits an int
	return false, nil
}

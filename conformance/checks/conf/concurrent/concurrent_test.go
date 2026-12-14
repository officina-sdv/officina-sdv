// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package concurrent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// simLab runs one apply that holds the lock until released.
type simLab struct {
	mu       sync.Mutex
	held     bool
	release  chan struct{}
	waits    bool // a broken deployer that waits for the lock
	clock    time.Time
	refusals []string
}

func newSim() *simLab {
	return &simLab{release: make(chan struct{}), clock: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
}

func (l *simLab) Run(_ context.Context, _ io.Reader, args ...string) (labkit.DeployerResult, error) {
	l.mu.Lock()
	if !l.held && args[0] == "apply" {
		l.held = true
		l.mu.Unlock()
		<-l.release
		return labkit.DeployerResult{}, nil
	}
	l.refusals = append(l.refusals, args[0])
	if l.waits {
		l.clock = l.clock.Add(10 * time.Minute)
	}
	n := len(l.refusals)
	l.mu.Unlock()
	if n == 2 {
		close(l.release)
	}
	if l.waits {
		return labkit.DeployerResult{}, nil
	}
	return labkit.DeployerResult{ExitCode: 7}, nil
}

func (l *simLab) WaitLocked(ctx context.Context, _ time.Duration) error {
	for {
		l.mu.Lock()
		h := l.held
		l.mu.Unlock()
		if h {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
}

func (l *simLab) Now() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.clock
}

func TestSecondRunsRefused(t *testing.T) {
	l := newSim()
	rep, err := Evaluate(context.Background(), l)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	if strings.Join(l.refusals, ",") != "apply,plan" {
		t.Errorf("refused runs = %v", l.refusals)
	}
}

func TestWaitingRunsFail(t *testing.T) {
	l := newSim()
	l.waits = true
	rep, err := Evaluate(context.Background(), l)
	if err != nil || rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s, err %v", rep.Verdict, err)
	}
	obs := strings.Join(rep.Observations, "\n")
	if !strings.Contains(obs, "apply during an apply exited 0, want 7") || !strings.Contains(obs, "waited instead of being refused") {
		t.Errorf("observations %v", rep.Observations)
	}
}

func TestWaitFileLocked(t *testing.T) {
	p := filepath.Join(t.TempDir(), "run.lock")
	if err := WaitFileLocked(context.Background(), p, 10*time.Millisecond, time.Millisecond); err == nil {
		t.Error("a missing lock file counted as held")
	}
	f, err := os.Create(p) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := WaitFileLocked(context.Background(), p, 10*time.Millisecond, time.Millisecond); err == nil {
		t.Error("an unlocked file counted as held")
	}
	// A lock held through another open file description blocks ours.
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	if err := WaitFileLocked(context.Background(), p, time.Second, time.Millisecond); err != nil {
		t.Errorf("held lock not seen: %v", err)
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

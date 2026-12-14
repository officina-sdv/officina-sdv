// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/s3gate"
)

// exclusiveChecks run first and alone in a run: conf.s3-gate creates
// temporary RGW users that no smoke check may see, so it ends, user hygiene
// included, before any other lab check starts.
var exclusiveChecks = map[string]bool{s3gate.Name: true}

// scheduleExclusive moves the exclusive checks to the front, keeping the
// order of the others.
func scheduleExclusive(selected []checks.Check) []checks.Check {
	out := make([]checks.Check, 0, len(selected))
	for _, c := range selected {
		if exclusiveChecks[c.Name] {
			out = append(out, c)
		}
	}
	for _, c := range selected {
		if !exclusiveChecks[c.Name] {
			out = append(out, c)
		}
	}
	return out
}

// lockLab takes the exclusive lock of a lab in the runner's state directory,
// so that two runs never use the same lab at the same time (in particular,
// no smoke check runs while conf.s3-gate runs). It returns the release
// function.
func lockLab(stateDir, lab string) (func(), error) {
	dir := filepath.Join(stateDir, "locks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("lab lock: %w", err)
	}
	path := filepath.Join(dir, lab+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // inside the runner's state directory
	if err != nil {
		return nil, fmt.Errorf("lab lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits in int
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another run on lab %s is in progress (it holds %s); smoke checks and conformance scenarios never run at the same time on one lab", lab, path)
		}
		return nil, fmt.Errorf("lab lock %s: %w", path, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // a file descriptor fits in int
		_ = f.Close()
	}, nil
}

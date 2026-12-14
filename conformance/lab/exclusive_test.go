// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// labRun prepares a harness, a lab file and a deployer image in a test
// registry.
func labRun(t *testing.T) (*harness, string, string) {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	digest := pushDeployer(t, host, deployerLabels())
	h := newHarness(t)
	return h, h.labFile(host, h.head), "ghcr.io/officina-sdv/officina-bootloader@" + digest
}

func TestLabLockRefusesASecondRun(t *testing.T) {
	h, lab, ref := labRun(t)
	dir := filepath.Join(h.state, "locks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "lab1.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits in int
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"run", "--lab", lab, "--suite", "smoke", "--deployer-image", ref, "--state", h.state},
		{"run", "--lab", lab, "conf.fake", "--deployer-image", ref, "--state", h.state},
	} {
		if code := h.run(args...); code != exitRefused {
			t.Fatalf("%v: exit %d while another run holds the lab lock, want %d", args, code, exitRefused)
		}
		if !strings.Contains(h.err.String(), "lab1") {
			t.Errorf("the refusal does not name the lab: %s", h.err.String())
		}
	}
	if len(h.ran) != 0 || len(h.records()) != 0 {
		t.Fatalf("checks ran (%v) or a record was written while the lab was locked", h.ran)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil { //nolint:gosec // a file descriptor fits in int
		t.Fatal(err)
	}
	if code := h.run("run", "--lab", lab, "--suite", "smoke", "--deployer-image", ref, "--state", h.state); code != exitPass {
		t.Fatalf("exit %d after the lock was released\n%s", code, h.err.String())
	}
}

func TestS3GateRunsFirstAndAlone(t *testing.T) {
	h, lab, ref := labRun(t)
	var order []string
	inFlight, maxInFlight := 0, 0
	register := func(name string, suite checks.Suite) {
		h.app.registry.MustRegister(checks.Check{Name: name, Suite: suite, Run: func(context.Context, *checks.Env) (checks.Report, error) {
			inFlight++
			if inFlight > maxInFlight {
				maxInFlight = inFlight
			}
			order = append(order, name)
			inFlight--
			return checks.Report{Verdict: checks.Pass}, nil
		}})
	}
	register("smoke.first", checks.SuiteSmoke)
	register("conf.s3-gate", checks.SuiteConformance)
	register("conf.other", checks.SuiteConformance)
	if code := h.run("run", "--lab", lab, "smoke.first", "conf.other", "conf.s3-gate", "--deployer-image", ref, "--state", h.state); code != exitPass {
		t.Fatalf("exit %d\n%s", code, h.err.String())
	}
	if len(order) != 3 || order[0] != "conf.s3-gate" {
		t.Fatalf("order %v: conf.s3-gate must run before every other lab check", order)
	}
	if maxInFlight != 1 {
		t.Errorf("%d checks ran at the same time", maxInFlight)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke"
)

// recordingCleaner records when the hygiene ran and what it removed.
type recordingCleaner struct {
	runID      string
	ranChecks  int
	h          *harness
	usersError error
}

func (c *recordingCleaner) DeleteUsers(_ context.Context, runID string) ([]string, error) {
	c.runID = runID
	for _, n := range c.h.ran {
		c.ranChecks += n
	}
	return []string{"smoke-officina-admin-" + runID}, c.usersError
}
func (c *recordingCleaner) DeleteRunObjects(context.Context, string) ([]string, error) {
	return nil, smoke.ErrNotCreated
}
func (c *recordingCleaner) DeleteCanary(context.Context) error { return smoke.ErrNotCreated }

func hygieneRun(t *testing.T, c *recordingCleaner) (*harness, int) {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	digest := pushDeployer(t, host, deployerLabels())
	h := newHarness(t)
	c.h = h
	h.app.cleaner = func(context.Context, *checks.Env) (smoke.Cleaner, error) { return c, nil }
	lab := h.labFile(host, h.head)
	code := h.run("run", "--lab", lab, "smoke.fake", "conf.fake", "--deployer-image", "ghcr.io/officina-sdv/officina-bootloader@"+digest, "--state", h.state)
	return h, code
}

// After the last check of a run with lab checks, the run hygiene removes
// the run's test data, the smoke users included.
func TestRunHygieneAfterTheLastCheck(t *testing.T) {
	c := &recordingCleaner{}
	h, code := hygieneRun(t, c)
	if code != exitPass {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	recs := h.records()
	if len(recs) != 1 {
		t.Fatalf("%d records", len(recs))
	}
	if c.runID != recs[0].RunID || c.ranChecks != 2 {
		t.Errorf("hygiene for run %q after %d checks, want run %s after both", c.runID, c.ranChecks, recs[0].RunID)
	}
	if !strings.Contains(h.out.String(), "smoke-officina-admin-"+recs[0].RunID) {
		t.Errorf("the output does not name the removed user:\n%s", h.out.String())
	}
}

// A run whose hygiene fails does not pass.
func TestFailedRunHygieneFailsTheRun(t *testing.T) {
	h, code := hygieneRun(t, &recordingCleaner{usersError: errors.New("identity provider refused")})
	if code != exitFail || !strings.Contains(h.err.String(), "hygiene") || !strings.Contains(h.err.String(), "identity provider refused") {
		t.Errorf("exit %d\n%s", code, h.err.String())
	}
	if recs := h.records(); len(recs) != 1 || recs[0].Verdict != "fail" {
		t.Errorf("records %d, verdict %v", len(recs), recs)
	}
}

// A run of offline checks only has no lab test data to remove.
func TestNoHygieneWithoutLabChecks(t *testing.T) {
	h := newHarness(t)
	called := false
	h.app.cleaner = func(context.Context, *checks.Env) (smoke.Cleaner, error) { called = true; return nil, nil }
	if code := h.run("run", "--local", "ci.one", "--state", h.state); code != exitPass || called {
		t.Errorf("exit %d, hygiene called %t", code, called)
	}
}

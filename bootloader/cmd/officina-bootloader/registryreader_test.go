// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// The promotion, the last use of the registry admin account, creates the
// smoke suite's read-only registry account and leaves it in the run
// directory for stage 5; the admin password is rotated afterwards as before.
func TestPromotionHandsTheSmokeSuiteARegistryReader(t *testing.T) {
	f := newStage3Fixture(t)
	w, _ := f.wiring()
	w.deployerToken = deployerToken
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	if err := w.promote(f.ctx); err != nil {
		t.Fatal(err)
	}
	name := "officina-smoke-" + strings.ToLower(s3RunID)
	var reader map[string]any
	for _, r := range f.harbor.robots {
		if r["name"] == name {
			reader = r
		}
	}
	if reader == nil || reader["level"] != "system" {
		t.Fatalf("no system reader %s among %v", name, f.harbor.robots)
	}
	robots, promoted := -1, f.log.first("promote")
	for i, e := range f.log.all() {
		if e == "harbor:POST /api/v2.0/robots" {
			robots = i
		}
	}
	if robots < 0 || robots > promoted {
		t.Errorf("the reader must be created while the admin account is held, before the promotion ends: %v", f.log.all())
	}
	path := w.s.registryReader
	if path == "" || filepath.Dir(path) != w.runDir {
		t.Fatalf("reader file %q, want one in the run directory %s", path, w.runDir)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("reader file: %v %v", st, err)
	}
	data, err := os.ReadFile(path) //nolint:gosec // the test's run directory
	if err != nil || string(data) != "robot$"+name+":robot-secret" {
		t.Errorf("reader file holds %q, %v", data, err)
	}
}

// A run removes the readers of earlier runs (ended or crashed) while it
// holds the admin account, before it creates its own; other system robots
// stay.
func TestPromotionRemovesEarlierReaders(t *testing.T) {
	f := newStage3Fixture(t)
	f.harbor.robotSeq = 2
	f.harbor.robots = append(f.harbor.robots,
		map[string]any{"id": float64(1), "name": "officina-smoke-01earlier", "level": "system"},
		map[string]any{"id": float64(2), "name": "officina-ci-integration", "level": "system"})
	w, _ := f.wiring()
	w.deployerToken = deployerToken
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	if err := w.promote(f.ctx); err != nil {
		t.Fatal(err)
	}
	got := f.harbor.systemRobots()
	slices.Sort(got)
	want := []string{"officina-ci-integration", "officina-smoke-" + strings.ToLower(s3RunID)}
	if !slices.Equal(got, want) {
		t.Errorf("system robots after the promotion %v, want %v", got, want)
	}
}

// A promotion that fails after creating the reader removes it while it still
// holds the admin account: no stage 5 follows that could use it.
func TestFailedPromotionRemovesItsReader(t *testing.T) {
	f := newStage3Fixture(t)
	w, _ := f.wiring()
	w.deployerToken = deployerToken
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("copy refused")
	w.env.promoteAll = func(context.Context, mirror.Options) ([]mirror.Result, error) { return nil, refused }
	if err := w.promote(f.ctx); !errors.Is(err, refused) {
		t.Fatalf("promotion error %v", err)
	}
	if got := f.harbor.systemRobots(); len(got) != 0 {
		t.Errorf("readers left after a failed promotion: %v", got)
	}
	if w.s.registryReader != "" {
		if _, err := os.Stat(w.s.registryReader); err == nil {
			t.Errorf("reader file %s left after a failed promotion", w.s.registryReader)
		}
	}
}

// An apply that has no registry reader at stage 5 (it resumed after stage 3,
// which creates the reader while it holds the admin account, or the
// registry refused the reader) says so before the smoke suite runs, naming
// the checks that will report the registry as not available for this run.
func TestStage5SaysWhenTheRunHasNoRegistryReader(t *testing.T) {
	e := installedLab(t)
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	for _, want := range []string{"no read-only registry account", "smoke.image-scan", "smoke.signatures", "not available for this run"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stage 5 without a registry reader: stderr lacks %q:\n%s", want, r.stderr)
		}
	}
}

// A reader the registry refuses does not fail the promotion: the smoke
// suite then runs without one and its registry checks say so.
func TestPromotionWithoutARegistryReader(t *testing.T) {
	f := newStage3Fixture(t)
	f.harbor.refuseReader = true
	w, _ := f.wiring()
	w.deployerToken = deployerToken
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	if err := w.promote(f.ctx); err != nil {
		t.Fatalf("a refused reader failed the promotion: %v", err)
	}
	if w.s.registryReader != "" {
		t.Errorf("reader file %q without a reader", w.s.registryReader)
	}
	if len(f.promoted) != 1 {
		t.Errorf("promotions %d", len(f.promoted))
	}
}

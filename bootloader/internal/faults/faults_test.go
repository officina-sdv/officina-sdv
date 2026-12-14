// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package faults_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/faults"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// On a test lab every point is announced and the named one ends the run.
func TestPointsOnATestLab(t *testing.T) {
	var out bytes.Buffer
	killed := ""
	p := faults.New(true, env(map[string]string{faults.EnvVar: "after-init"}), &out)
	p.Kill = func(point string) { killed = point }
	p.Reach("stage-1")
	if killed != "" {
		t.Fatalf("killed at %s", killed)
	}
	p.Reach("after-init")
	if killed != "after-init" {
		t.Errorf("not killed at the named point: %q", killed)
	}
	want := "fault point stage-1 reached\nfault point after-init reached\n"
	if out.String() != want {
		t.Errorf("output %q, want %q", out.String(), want)
	}
	if p.Target() != "after-init" {
		t.Errorf("target %q", p.Target())
	}
}

// Without conformance.enabled the variable is ignored: nothing is printed,
// nothing ends, and the deployer is told so once.
func TestPointsElsewhere(t *testing.T) {
	var out bytes.Buffer
	p := faults.New(false, env(map[string]string{faults.EnvVar: "stage-2"}), &out)
	p.Kill = func(string) { t.Fatal("killed on a lab without conformance") }
	p.Reach("stage-2")
	if out.Len() != 0 {
		t.Errorf("output %q", out.String())
	}
	if !p.Ignored() {
		t.Error("the ignored variable is not reported")
	}
	if p.Target() != "" {
		t.Errorf("target %q on a lab without conformance", p.Target())
	}
}

// A test lab without the variable still announces the points, so that the
// runner can act on them (a reboot during stage 1).
func TestPointsWithoutTarget(t *testing.T) {
	var out bytes.Buffer
	p := faults.New(true, env(nil), &out)
	p.Kill = func(string) { t.Fatal("killed without a target") }
	p.Reach("stage-1")
	if !strings.Contains(out.String(), "fault point stage-1 reached") || p.Ignored() {
		t.Errorf("output %q", out.String())
	}
}

// A nil set of points does nothing.
func TestNilPoints(t *testing.T) {
	var p *faults.Points
	p.Reach("stage-1")
	if p.Target() != "" || p.Ignored() {
		t.Error("nil points report a target")
	}
}

func TestStagePoint(t *testing.T) {
	if faults.Stage(3) != "stage-3" {
		t.Errorf("stage point %q", faults.Stage(3))
	}
}

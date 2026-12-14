// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package interrupted

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// scriptLab is a lab whose deployer container is a shell script.
func scriptLab(t *testing.T, script string, argvs *[][]string) (*LabSource, *confkittest.Driver) {
	t.Helper()
	dir := t.TempDir()
	drv := &confkittest.Driver{}
	d := &labkit.ContainerDeployer{Image: "deployer@sha256:1", ConfigDir: dir, StateDir: dir,
		Exec: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			*argvs = append(*argvs, append([]string{name}, args...))
			return exec.CommandContext(ctx, "sh", "-c", script)
		}}
	lab := &confkit.Lab{Env: &checks.Env{}, Deployer: d, Driver: drv, File: &driver.LabFile{Servers: []driver.Server{
		{Name: "node1", Address: "192.0.2.11"}, {Name: "node2", Address: "192.0.2.12"}, {Name: "node3", Address: "192.0.2.13"},
	}}}
	return &LabSource{Lab: lab}, drv
}

func hasEnv(argv []string, kv string) bool {
	i := slices.Index(argv, kv)
	return i > 0 && argv[i-1] == "-e"
}

// A fault point is set through the deployer's environment; the run must
// end there, as a killed run does.
func TestInterruptSetsTheFaultPoint(t *testing.T) {
	var argvs [][]string
	s, _ := scriptLab(t, "echo 'fault point stage-2 reached' >&2; exit 137", &argvs)
	if err := s.Interrupt(context.Background(), InStage(2)); err != nil {
		t.Fatal(err)
	}
	if len(argvs) != 1 || !hasEnv(argvs[0], "OFFICINA_CONFORMANCE_FAULT=stage-2") || !slices.Contains(argvs[0], "apply") {
		t.Errorf("argv %v", argvs)
	}
}

// A run that completes was not interrupted: the scenario cannot go on.
func TestInterruptThatDoesNotStop(t *testing.T) {
	var argvs [][]string
	s, _ := scriptLab(t, "exit 0", &argvs)
	err := s.Interrupt(context.Background(), AfterInit)
	if err == nil || !strings.Contains(err.Error(), "after-init") {
		t.Fatalf("err %v, want a run not stopped at after-init", err)
	}
}

// The reboot during stage 1 follows the announced fault point.
func TestRebootDuringStage1(t *testing.T) {
	var argvs [][]string
	s, drv := scriptLab(t, "echo 'fault point stage-1 reached' >&2; sleep 0.1; exit 1", &argvs)
	res, err := s.RebootDuringStage1(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 1 || !drv.Called("Reboot node2") {
		t.Errorf("exit %d, driver calls %v", res.ExitCode, drv.Calls)
	}
	for _, a := range argvs[0] {
		if strings.HasPrefix(a, "OFFICINA_CONFORMANCE_FAULT=") {
			t.Errorf("a reboot run sets a fault point: %v", argvs[0])
		}
	}
}

// Without the stage-1 announcement (a lab without conformance.enabled) no
// server is rebooted and the scenario says why.
func TestRebootWithoutTheAnnouncement(t *testing.T) {
	var argvs [][]string
	s, drv := scriptLab(t, "exit 0", &argvs)
	_, err := s.RebootDuringStage1(context.Background())
	if err == nil || !strings.Contains(err.Error(), "conformance.enabled") || len(drv.Calls) != 0 {
		t.Errorf("err %v, calls %v", err, drv.Calls)
	}
}

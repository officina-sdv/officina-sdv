// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// simLab simulates the deployer's preflight on a lab with injected faults.
type simLab struct {
	off       bool
	offset    time.Duration
	noSync    bool
	warnOnly6 bool // a broken deployer that only warns at 6 s
	noServer  bool // results without the server name
	drv       *simDriver
}

type simDriver struct {
	confkittest.Driver
	lab *simLab
}

func (d *simDriver) PowerOff(context.Context, string) error { d.lab.off = true; return nil }
func (d *simDriver) PowerOn(context.Context, string) error  { d.lab.off = false; return nil }
func (d *simDriver) SkewClock(_ context.Context, _ string, o time.Duration) error {
	d.lab.offset += o
	return nil
}
func (d *simDriver) StopTimeService(context.Context, string) error  { d.lab.noSync = true; return nil }
func (d *simDriver) StartTimeService(context.Context, string) error { d.lab.noSync = false; return nil }

type variantCmds struct {
	lab *simLab
	v   Variant
}

func (c variantCmds) Run(_ context.Context, _ io.Reader, args ...string) (labkit.DeployerResult, error) {
	return c.lab.answer(c.v, args), nil
}

func (l *simLab) answer(v Variant, args []string) labkit.DeployerResult {
	server := "node3"
	if l.noServer {
		server = ""
	}
	var results []confkit.PreflightResult
	var blockers []confkit.Named
	add := func(name, verdict string, details map[string]any) {
		results = append(results, confkit.PreflightResult{Name: name, Verdict: verdict, Details: details})
		if verdict == "fail" || verdict == "block" {
			blockers = append(blockers, confkit.Named{Name: name})
		}
	}
	add("preflight.hardware", "warn", map[string]any{"server": server, "disk": "vdb", "transport": "virtio", "message": "not NVMe"})
	if l.off {
		add("preflight.reachability", "fail", map[string]any{"server": server})
	}
	if v == WrongDNS {
		add("preflight.dns", "fail", map[string]any{"names": []string{"*.lab1.example.org"}})
	}
	if v == ExpiredCA {
		add("preflight.ca", "fail", map[string]any{"reason": "expired"})
	}
	switch off := l.offset; {
	case off > 5*time.Second && !l.warnOnly6:
		add("preflight.clock", "block", map[string]any{"server": server, "offsetMs": off.Milliseconds()})
	case off > time.Second:
		add("preflight.clock", "warn", map[string]any{"server": server, "offsetMs": off.Milliseconds()})
	}
	if l.noSync {
		add("preflight.timesync", "block", map[string]any{"server": server})
	}
	exit := 0
	if len(blockers) > 0 {
		exit = confkit.ExitPreflight
	}
	if args[0] == "apply" {
		return labkit.DeployerResult{ExitCode: exit}
	}
	return confkittest.Result(exit, map[string]any{"preflight": results, "applyBlockers": blockers})
}

type fakeSource struct {
	lab *simLab
}

func (f fakeSource) Run(_ context.Context, _ io.Reader, args ...string) (labkit.DeployerResult, error) {
	return f.lab.answer("", args), nil
}
func (f fakeSource) Driver() driver.Driver { return f.lab.drv }
func (f fakeSource) Servers() []string     { return []string{"node1", "node2", "node3"} }
func (f fakeSource) Variant(v Variant) (confkit.Commands, func(), error) {
	return variantCmds{f.lab, v}, func() {}, nil
}
func (f fakeSource) WaitReachable(context.Context, string) error { return nil }
func (f fakeSource) VMLab() bool                                 { return true }

func newSim() *simLab {
	l := &simLab{}
	l.drv = &simDriver{lab: l}
	return l
}

func TestCorrectPreflightPasses(t *testing.T) {
	l := newSim()
	rep, err := Evaluate(context.Background(), fakeSource{l})
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	if l.off || l.offset != 0 || l.noSync {
		t.Errorf("faults not restored: %+v", l)
	}
	if f := rep.Details["faults"].([]Fault); len(f) != 7 {
		t.Errorf("faults = %+v", f)
	}
}

func TestPreflightFailures(t *testing.T) {
	t.Run("6 s only warns", func(t *testing.T) {
		l := newSim()
		l.warnOnly6 = true
		rep, _ := Evaluate(context.Background(), fakeSource{l})
		if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), `clock +6 s: preflight.clock is "warn", want "block"`) {
			t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
		}
	})
	t.Run("server not named", func(t *testing.T) {
		l := newSim()
		l.noServer = true
		rep, _ := Evaluate(context.Background(), fakeSource{l})
		if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "does not name the server") {
			t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
		}
	})
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

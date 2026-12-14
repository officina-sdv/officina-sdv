// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package imagescanblock

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

var in = Inputs{
	BlockRevision: "r1", BlockFinding: "CVE-2026-1111",
	RepromoteRevision: "r2", RepromoteDigest: "sha256:abc", RepromoteFinding: "CVE-2026-2222",
	RepromotePod: "test/fixture-0", RepromoteExcepted: "r3",
}

type fakeSource struct {
	serves      bool
	gateOpen    bool // a broken gate that promotes anything
	podStops    bool
	exceptFails bool
}

func (f *fakeSource) PushFixture(context.Context) (string, error) {
	return "harbor.lab1.example.org/officina-integration/image-scan-fixture@sha256:f", nil
}
func (f *fakeSource) Pull(context.Context, string) error {
	if f.serves {
		return nil
	}
	return errors.New("412 Precondition Failed: current image with 2 vulnerabilities cannot be pulled")
}
func (f *fakeSource) Apply(_ context.Context, rev string) (labkit.DeployerResult, error) {
	switch {
	case rev == "r3" && !f.exceptFails, f.gateOpen:
		return labkit.DeployerResult{}, nil
	case rev == "r1":
		return labkit.DeployerResult{ExitCode: 8, Stderr: []byte("critical finding CVE-2026-1111 is not excepted")}, nil
	case rev == "r2":
		return labkit.DeployerResult{ExitCode: 8, Stderr: []byte("sha256:abc: critical finding CVE-2026-2222 is not excepted")}, nil
	}
	return labkit.DeployerResult{ExitCode: 8}, nil
}
func (f *fakeSource) NewestRecord(context.Context, time.Time) (*confkit.RecordInfo, error) {
	r := &confkit.RecordInfo{SmokeVerdict: "fail"}
	r.Outcome.Result, r.Outcome.StageReached, r.Outcome.ExitCode, r.Outcome.Reason = "aborted", 3, 8, "critical finding CVE-2026-1111"
	return r, nil
}
func (f *fakeSource) PodRunning(context.Context, string) (bool, error) { return !f.podStops, nil }
func (f *fakeSource) Now() time.Time                                   { return time.Now() }

func TestScanGatePasses(t *testing.T) {
	rep, err := Evaluate(context.Background(), &fakeSource{}, in)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
}

func TestScanGateFailures(t *testing.T) {
	for name, c := range map[string]struct {
		f    *fakeSource
		want string
	}{
		"pull served":     {&fakeSource{serves: true}, "served the known-vulnerable fixture"},
		"gate open":       {&fakeSource{gateOpen: true}, "exited 0, want 8 naming CVE-2026-1111"},
		"pod stopped":     {&fakeSource{podStops: true}, "pod test/fixture-0 stopped"},
		"exception fails": {&fakeSource{exceptFails: true}, "unexpired exception exited 8"},
	} {
		rep, err := Evaluate(context.Background(), c.f, in)
		if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
			t.Errorf("%s: verdict %s, err %v, %v", name, rep.Verdict, err, rep.Observations)
		}
	}
}

func TestInputsAndEmptyLab(t *testing.T) {
	if _, err := ReadInputs(&checks.Env{}); err == nil {
		t.Error("inputs without options")
	}
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

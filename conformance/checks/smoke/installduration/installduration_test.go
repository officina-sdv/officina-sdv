// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package installduration

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

var end = time.Date(2026, 11, 1, 18, 0, 0, 0, time.UTC)

type fakeSource struct {
	state *InstallState
	rec   *labkit.EvidenceRecord
	count int
}

func (f fakeSource) InstallState(context.Context) (*InstallState, error) { return f.state, nil }
func (f fakeSource) NewestRecord(context.Context) (*labkit.EvidenceRecord, int, error) {
	return f.rec, f.count, nil
}
func (f fakeSource) Now() time.Time { return end }

func at(d time.Duration) *time.Time { t := end.Add(-d); return &t }

func evaluate(t *testing.T, f fakeSource) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestFreshInstallWithinEightHours(t *testing.T) {
	rep := evaluate(t, fakeSource{state: &InstallState{LabName: "lab1", FirstPlanAt: at(7 * time.Hour)}})
	if rep.Verdict != checks.Pass || rep.Details["freshInstall"] != true || rep.Details["durationSeconds"] != 7*3600 {
		t.Errorf("verdict %s, details %v", rep.Verdict, rep.Details)
	}
}

func TestFreshInstallOverEightHoursFails(t *testing.T) {
	rep := evaluate(t, fakeSource{state: &InstallState{LabName: "lab1", FirstPlanAt: at(9 * time.Hour)}})
	if rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, want fail", rep.Verdict)
	}
}

func TestLaterApplyPasses(t *testing.T) {
	rep := evaluate(t, fakeSource{state: &InstallState{LabName: "lab1", FirstPlanAt: at(90 * 24 * time.Hour), InstalledAt: at(89 * 24 * time.Hour)}})
	if rep.Verdict != checks.Pass || rep.Details["freshInstall"] != false {
		t.Errorf("verdict %s, details %v", rep.Verdict, rep.Details)
	}
}

func TestStoredRecordOutsideTheDeployer(t *testing.T) {
	rec := &labkit.EvidenceRecord{}
	rec.Timings.FirstPlanAt = at(10 * time.Hour)
	rec.Timings.Hardware = []map[string]any{{"hostname": "node1", "cpuCores": 16}}
	if rep := evaluate(t, fakeSource{rec: rec, count: 1}); rep.Verdict != checks.Fail {
		t.Errorf("first install over 8 h from the stored record: verdict %s", rep.Verdict)
	}
	rep := evaluate(t, fakeSource{rec: rec, count: 3})
	if rep.Verdict != checks.Pass || len(rep.Details["hardware"].([]map[string]any)) != 1 {
		t.Errorf("later install: verdict %s, details %v", rep.Verdict, rep.Details)
	}
}

func TestNoFirstPlanTime(t *testing.T) {
	if rep := evaluate(t, fakeSource{state: &InstallState{LabName: "lab1"}}); rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, want fail", rep.Verdict)
	}
	if _, err := Evaluate(context.Background(), fakeSource{}); err == nil {
		t.Error("no source of the first-plan time was not an error")
	}
}

func TestStateFile(t *testing.T) {
	dir := t.TempDir()
	s := &LabSource{StateDir: dir, Lab: "lab1"}
	if st, err := s.InstallState(context.Background()); err != nil || st != nil {
		t.Fatalf("missing file: %v %v", st, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "install-state.json"), []byte(`{"labName":"lab1","firstPlanAt":"2026-11-01T10:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := s.InstallState(context.Background())
	if err != nil || st == nil || st.FirstPlanAt == nil || st.InstalledAt != nil {
		t.Errorf("state %+v, err %v", st, err)
	}
	s.Lab = "lab2"
	if st, _ := s.InstallState(context.Background()); st != nil {
		t.Error("a state file of another lab was used")
	}
	env := &checks.Env{Lab: checks.Lab{Name: "lab1"}, Options: map[string]string{labkit.OptionDeployerState: dir}}
	if res := checks.Execute(context.Background(), Check, env); res.Verdict == checks.Error {
		t.Errorf("the state file was not used: %v", res.Observations)
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

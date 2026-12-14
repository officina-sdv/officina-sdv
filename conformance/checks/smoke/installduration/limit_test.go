// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package installduration

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// smallLab is a lab on the small profile: its profile file lists the limit
// part of this check as not applicable.
func smallLab() checks.Lab {
	return checks.Lab{Name: "lab1", Profile: "small", Target: checks.TargetServers,
		NotApplicable: []checks.NotApplicableEntry{{Name: Name, Part: "limit", Reason: checks.ReasonProfile}}}
}

func evaluateLab(t *testing.T, f fakeSource, lab checks.Lab) checks.Report {
	t.Helper()
	rep, err := EvaluateLab(context.Background(), f, lab)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// On the small profile the install time is recorded, without the limit.
func TestSmallProfileRecordsTheDurationWithoutTheLimit(t *testing.T) {
	rep := evaluateLab(t, fakeSource{state: &InstallState{LabName: "lab1", FirstPlanAt: at(9 * time.Hour)}}, smallLab())
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s %v, want pass: the limit does not apply", rep.Verdict, rep.Observations)
	}
	if rep.Details["limitApplies"] != false || rep.Details["durationSeconds"] != 9*3600 || rep.Details["freshInstall"] != true {
		t.Errorf("details %v, want limitApplies false and the duration recorded", rep.Details)
	}
	want := []checks.NotApplicablePart{{Part: "limit", Reason: checks.ReasonProfile}}
	if !reflect.DeepEqual(rep.Details["notApplicable"], want) {
		t.Errorf("notApplicable %v, want %v", rep.Details["notApplicable"], want)
	}
}

func TestMinimumProfileKeepsTheLimit(t *testing.T) {
	lab := checks.Lab{Name: "lab1", Profile: "minimum", Target: checks.TargetServers}
	rep := evaluateLab(t, fakeSource{state: &InstallState{LabName: "lab1", FirstPlanAt: at(9 * time.Hour)}}, lab)
	if rep.Verdict != checks.Fail || rep.Details["limitApplies"] != true {
		t.Fatalf("verdict %s details %v, want fail with limitApplies true", rep.Verdict, rep.Details)
	}
	if _, ok := rep.Details["notApplicable"]; ok {
		t.Errorf("notApplicable reported on the minimum profile: %v", rep.Details["notApplicable"])
	}
	rep = evaluateLab(t, fakeSource{state: &InstallState{LabName: "lab1", FirstPlanAt: at(7 * time.Hour)}}, lab)
	if rep.Verdict != checks.Pass || rep.Details["limitApplies"] != true {
		t.Errorf("verdict %s details %v", rep.Verdict, rep.Details)
	}
}

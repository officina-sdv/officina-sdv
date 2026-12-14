// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// installedLab is a lab with a cluster and the published platform signing
// key, with the repository's lock for the component manifest.
func installedLab(t *testing.T) *labEnv {
	t.Helper()
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	publishSigningKey(t, e)
	return e
}

// fullStages are fake stages 1 to 4 and the production stage 5.
func fullStages(log *stageLog) []stages.Stage {
	return append(fakeStages(log, 1, 2, 3, 4), stage5Slot{})
}

var storedLine = regexp.MustCompile(`(?m)^evidence record (\S+) stored (records/lab1/\d{4}/\d{2}/\S+\.json)$`)

// storedRecord returns this run's record from the evidence bucket.
func (e *labEnv) storedRecord(stderr string) map[string]any {
	e.t.Helper()
	m := storedLine.FindStringSubmatch(stderr)
	if m == nil {
		e.t.Fatalf("no stored evidence-record line in %q", stderr)
	}
	if !strings.Contains(stderr, "evidence record "+m[1]+" uploading "+m[2]) {
		e.t.Errorf("no uploading line before the stored line: %q", stderr)
	}
	obj := e.store.Latest("officina-evidence", m[2])
	if obj == nil {
		e.t.Fatalf("record %s not in the bucket", m[2])
	}
	var doc map[string]any
	if err := json.Unmarshal(obj.Body, &doc); err != nil {
		e.t.Fatal(err)
	}
	return doc
}

func (e *labEnv) installed() bool {
	e.t.Helper()
	st, ok, err := stages.NewInstallStateStore(e.state, nil).Load()
	if err != nil {
		e.t.Fatal(err)
	}
	return ok && st.InstalledAt != nil
}

func TestApplyCompletedStoresItsRecord(t *testing.T) {
	e := installedLab(t)
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	doc := e.storedRecord(r.stderr)
	out, _ := doc["outcome"].(map[string]any)
	smoke, _ := doc["smoke"].(map[string]any)
	if out["result"] != "completed" || out["stageReached"] != float64(5) || out["exitCode"] != float64(0) || smoke["verdict"] != "pass" {
		t.Errorf("outcome %v, smoke %v", out, smoke)
	}
	if e.smokeCalls != 1 || !e.installed() {
		t.Errorf("smoke ran %d times, installed %t", e.smokeCalls, e.installed())
	}
	if len(e.newPendingRecords()) != 0 {
		t.Error("a completed run left a pending record")
	}
	e.requireApplyAudit("success")
	e.requireLocksReleased()
}

func TestApplySmokeFailureExits5WithACompletedRecord(t *testing.T) {
	e := installedLab(t)
	e.smokePassed = false
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitSmokeOrDeviation {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitSmokeOrDeviation, r.stderr)
	}
	doc := e.storedRecord(r.stderr)
	out, _ := doc["outcome"].(map[string]any)
	smoke, _ := doc["smoke"].(map[string]any)
	if out["result"] != "completed" || out["exitCode"] != float64(exitSmokeOrDeviation) || smoke["verdict"] != "fail" {
		t.Errorf("outcome %v, smoke %v", out, smoke)
	}
	if e.installed() {
		t.Error("a lab whose smoke suite failed was marked installed")
	}
	if strings.Count(r.stderr, " stored records/") != 1 {
		t.Errorf("more than one record stored: %s", r.stderr)
	}
	e.requireApplyAudit("failure")
}

func TestApplyEvidencePendingExits6(t *testing.T) {
	e := installedLab(t)
	e.store.SetUnavailable(true)
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitEvidenceNotStored {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitEvidenceNotStored, r.stderr)
	}
	recs := e.newPendingRecords()
	if len(recs) != 1 {
		t.Fatalf("pending records %d, want 1", len(recs))
	}
	for name, doc := range recs {
		out, _ := doc["outcome"].(map[string]any)
		if out["result"] != "completed" {
			t.Errorf("pending record %s outcome %v", name, out)
		}
		if !strings.Contains(r.stderr, "evidence record "+strings.TrimSuffix(name, ".json")+" pending ") {
			t.Errorf("no pending line for %s: %s", name, r.stderr)
		}
	}
	if !e.installed() {
		t.Error("a passing lab was not marked installed because its record is pending")
	}
}

func TestApplyJSONCarriesTheEvidence(t *testing.T) {
	e := installedLab(t)
	r := e.runApply(fullStages(&stageLog{}), "--output", "json")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	var doc struct {
		Evidence struct {
			RunID string `json:"runId"`
			State string `json:"state"`
			Key   string `json:"key"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatalf("JSON output: %v", err)
	}
	if doc.Evidence.State != "stored" || doc.Evidence.RunID == "" || !strings.HasPrefix(doc.Evidence.Key, "records/lab1/") {
		t.Errorf("evidence %+v", doc.Evidence)
	}
}

// The hand-over warning is printed at the start (in the plan) and at the end
// of the run while a file is left, and never when none is.
func TestApplyHandoverWarningAtStartAndEnd(t *testing.T) {
	e := installedLab(t)
	dir := filepath.Join(e.state, "handover")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "recovery-shares-01JOLDRUN.txt")
	if err := os.WriteFile(file, []byte("shares\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	// At the start the plan carries the warning; at the end it names its
	// name and the file on standard error.
	if !strings.Contains(r.stdout, "warning: hand-over file "+file) || !strings.Contains(r.stderr, "warning handover.present: hand-over file "+file) {
		t.Errorf("warning not printed at start and end:\nstdout %s\nstderr %s", r.stdout, r.stderr)
	}
	e2 := installedLab(t)
	r = e2.runApply(fullStages(&stageLog{}))
	if strings.Contains(r.stdout+r.stderr, "handover.present") {
		t.Errorf("warning printed without a hand-over file")
	}
}

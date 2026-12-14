// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const notInRelease = "is not part of this release"

// stageFailure is a stage error with an exit status.
type stageFailure struct{ code int }

func (e stageFailure) Error() string { return fmt.Sprintf("stage failed (exit %d)", e.code) }
func (e stageFailure) ExitCode() int { return e.code }

// applyStage is a fake stage: it records that it ran, asks the run for each
// of its changes before making it, and fails when told to.
type applyStage struct {
	n       int
	err     error
	changes []stages.Change
	log     *stageLog
}

type stageLog struct {
	ran  []int
	made []string
}

func (s applyStage) Number() int  { return s.n }
func (s applyStage) Name() string { return fmt.Sprintf("stage%d", s.n) }

func (s applyStage) Run(_ context.Context, rc *stages.RunContext) error {
	s.log.ran = append(s.log.ran, s.n)
	for _, c := range s.changes {
		if err := rc.Change(c); err != nil {
			return err
		}
		s.log.made = append(s.log.made, c.Resource)
	}
	return s.err
}

func fakeStages(log *stageLog, numbers ...int) []stages.Stage {
	out := make([]stages.Stage, 0, len(numbers))
	for _, n := range numbers {
		out = append(out, applyStage{n: n, log: log})
	}
	return out
}

// runApply runs apply with the given stages registered.
func (e *labEnv) runApply(ss []stages.Stage, args ...string) result {
	e.t.Helper()
	var out, errOut bytes.Buffer
	d := e.deps(&out, &errOut)
	d.applyStages = ss
	code := run(append(append([]string{"apply"}, args...), "--config", "/etc/officina/lab.yaml"), d)
	return result{code: code, stdout: out.String(), stderr: errOut.String()}
}

// newPendingRecords returns the pending evidence records written by the run,
// that is every pending record except the one the fixture placed.
func (e *labEnv) newPendingRecords() map[string]map[string]any {
	e.t.Helper()
	out := map[string]map[string]any{}
	entries, err := os.ReadDir(filepath.Join(e.state, "pending-upload"))
	if err != nil {
		e.t.Fatal(err)
	}
	for _, en := range entries {
		if en.Name() == pendingRunID+".json" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(e.state, "pending-upload", en.Name()))
		if err != nil {
			e.t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			e.t.Fatalf("pending record %s is not JSON: %v", en.Name(), err)
		}
		out[en.Name()] = doc
	}
	return out
}

// requireAbortedRecord checks that the run left exactly one aborted evidence
// record on the state volume with the stage and exit status.
func (e *labEnv) requireAbortedRecord(stage, exit int, reason string) {
	e.t.Helper()
	recs := e.newPendingRecords()
	if len(recs) != 1 {
		e.t.Fatalf("new pending evidence records: %d, want 1", len(recs))
	}
	for name, doc := range recs {
		id, _ := doc["recordId"].(string)
		if name != id+".json" {
			e.t.Errorf("pending record %s holds recordId %q", name, id)
		}
		out, _ := doc["outcome"].(map[string]any)
		if out["result"] != "aborted" || out["stageReached"] != float64(stage) || out["exitCode"] != float64(exit) {
			e.t.Errorf("outcome %v, want aborted at stage %d with exit %d", out, stage, exit)
		}
		if r, _ := out["reason"].(string); !strings.Contains(r, reason) {
			e.t.Errorf("reason %q does not contain %q", r, reason)
		}
		smoke, _ := doc["smoke"].(map[string]any)
		if smoke["verdict"] != "fail" {
			e.t.Errorf("smoke %v, want verdict fail", smoke)
		}
		if checks, ok := smoke["checks"].([]any); !ok || len(checks) != 0 {
			e.t.Errorf("smoke checks %v, want an empty list", smoke["checks"])
		}
		if doc["kind"] != "InstallEvidenceRecord" {
			e.t.Errorf("kind %v", doc["kind"])
		}
	}
}

// requireApplyAudit checks that the run's start and end audit events were
// kept, the end event with the result.
func (e *labEnv) requireApplyAudit(result string) {
	e.t.Helper()
	// The events are in the spool, or in the audit bucket when it answered.
	var spool strings.Builder
	entries, _ := os.ReadDir(filepath.Join(e.state, "audit-spool"))
	for _, en := range entries {
		b, _ := os.ReadFile(filepath.Join(e.state, "audit-spool", en.Name()))
		spool.Write(b)
	}
	for _, k := range e.store.Keys("officina-audit", "audit/deployer/") {
		spool.Write(e.store.Latest("officina-audit", k).Body)
	}
	found := false
	for line := range strings.Lines(spool.String()) {
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		what, _ := ev["what"].(map[string]any)
		details, _ := what["details"].(map[string]any)
		if what["action"] == "deployer.apply" && details["phase"] == "end" && ev["result"] == result {
			found = true
		}
	}
	if !found {
		e.t.Errorf("no end audit event of the apply run with result %s", result)
	}
}

func TestApplyRefusesOnABlocker(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.preflightEnv = planner.Environment{ApplyBlockers: []planner.Blocker{{Name: "preflight.timesync", Reason: "time synchronisation is not running on node2"}}}
	log := &stageLog{}
	r := e.runApply(fakeStages(log, 1, 2, 3, 4, 5))
	if r.code != exitEnvironment {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitEnvironment, r.stderr)
	}
	if len(log.ran) != 0 {
		t.Errorf("stages ran despite the blocker: %v", log.ran)
	}
	if recs := e.newPendingRecords(); len(recs) != 0 {
		t.Errorf("a refused run built an evidence record: %v", recs)
	}
	e.requireLocksReleased()
	e.requirePendingRecordKept()
}

func TestApplyStopsAtTheFirstStageNotInThisRelease(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.store.SetUnavailable(true)
	log := &stageLog{}
	r := e.runApply(fakeStages(log, 1))
	if r.code != exitInternal {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitInternal, r.stderr)
	}
	msg := "stopped after stage 1: stage 2 " + notInRelease
	if !strings.Contains(r.stderr, msg) {
		t.Errorf("stderr %q does not say %q", r.stderr, msg)
	}
	if !slices.Equal(log.ran, []int{1}) {
		t.Errorf("stages ran %v", log.ran)
	}
	e.requireAbortedRecord(1, exitInternal, msg)
	e.requireApplyAudit("failure")
	e.requireLocksReleased()
	e.requireNoServerWrite()
}

func TestApplyStageFailureLeavesAnAbortedRecord(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.store.SetUnavailable(true)
	log := &stageLog{}
	ss := fakeStages(log, 1, 2, 3, 4, 5)
	failing := ss[1].(applyStage)
	failing.err = stageFailure{exitArtefact}
	ss[1] = failing
	r := e.runApply(ss)
	if r.code != exitArtefact {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitArtefact, r.stderr)
	}
	if strings.Contains(r.stderr, notInRelease) {
		t.Errorf("a failing stage was reported as missing: %s", r.stderr)
	}
	if !slices.Equal(log.ran, []int{1, 2}) {
		t.Errorf("stages ran %v", log.ran)
	}
	e.requireAbortedRecord(2, exitArtefact, "stage 2")
	e.requireApplyAudit("failure")
	e.requireLocksReleased()
}

func TestApplyWithEveryStageNeverStopsEarly(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	log := &stageLog{}
	r := e.runApply(fakeStages(log, 1, 2, 3, 4, 5))
	if r.code != exitOK {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitOK, r.stderr)
	}
	if strings.Contains(r.stdout+r.stderr, notInRelease) {
		t.Errorf("a full build printed the stop message: %s %s", r.stdout, r.stderr)
	}
	if !slices.Equal(log.ran, []int{1, 2, 3, 4, 5}) {
		t.Errorf("stages ran %v", log.ran)
	}
	e.requireApplyAudit("success")
	e.requireLocksReleased()
}

const plannedResource = "node1/os_baseline : Create the data mount point"

func TestApplyReportsTheChangesItMade(t *testing.T) {
	for _, output := range []string{"text", "json"} {
		t.Run(output, func(t *testing.T) {
			e := newLabEnv(t, "fresh", true)
			log := &stageLog{}
			s1 := applyStage{n: 1, log: log, changes: []stages.Change{
				{Layer: stages.LayerInfrastructure, Stage: "stage1", Resource: plannedResource, Action: "create"},
			}}
			r := e.runApply([]stages.Stage{s1}, "--operator", "jdoe", "--output", output)
			if r.code != exitInternal {
				t.Fatalf("exit %d, want %d (stopped after stage 1); stderr %s", r.code, exitInternal, r.stderr)
			}
			if !slices.Equal(log.made, []string{plannedResource}) {
				t.Errorf("changes made %v", log.made)
			}
			if output == "text" {
				if !strings.Contains(r.stdout, plannedResource) {
					t.Errorf("text output does not list the applied change: %q", r.stdout)
				}
				return
			}
			var doc struct {
				RunID   string `json:"runId"`
				Applied struct {
					Infrastructure []planner.InfraChange  `json:"infrastructure"`
					GitOps         []planner.GitOpsChange `json:"gitops"`
				} `json:"applied"`
				ChangeCount *int `json:"changeCount"`
			}
			if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
				t.Fatalf("apply output is not one JSON document: %v\n%s", err, r.stdout)
			}
			if doc.RunID == "" || doc.ChangeCount == nil {
				t.Errorf("the apply document does not carry the plan: %s", r.stdout)
			}
			if len(doc.Applied.Infrastructure) != 1 || doc.Applied.Infrastructure[0].Resource != plannedResource ||
				doc.Applied.Infrastructure[0].Stage != "stage1" || doc.Applied.Infrastructure[0].Action != "create" {
				t.Errorf("applied.infrastructure %+v", doc.Applied.Infrastructure)
			}
			if doc.Applied.GitOps == nil || len(doc.Applied.GitOps) != 0 {
				t.Errorf("applied.gitops %+v, want an empty list", doc.Applied.GitOps)
			}
		})
	}
}

func TestApplyStopsBeforeAnUnplannedChange(t *testing.T) {
	e := newLabEnv(t, "fresh", true)
	log := &stageLog{}
	s1 := applyStage{n: 1, log: log, changes: []stages.Change{
		{Layer: stages.LayerInfrastructure, Stage: "stage1", Resource: plannedResource, Action: "create"},
		{Layer: stages.LayerInfrastructure, Stage: "stage1", Resource: "node1/os_baseline : Unplanned task", Action: "create"},
	}}
	r := e.runApply([]stages.Stage{s1, applyStage{n: 2, log: log}}, "--operator", "jdoe")
	if r.code != exitInternal {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitInternal, r.stderr)
	}
	if !strings.Contains(r.stderr, "node1/os_baseline : Unplanned task") {
		t.Errorf("stderr %q does not name the unplanned resource", r.stderr)
	}
	if !slices.Equal(log.made, []string{plannedResource}) {
		t.Errorf("changes made %v, want only the planned one", log.made)
	}
	if !slices.Equal(log.ran, []int{1}) {
		t.Errorf("stages ran %v", log.ran)
	}
	e.requireAbortedRecord(1, exitInternal, "Unplanned task")
	e.requireLocksReleased()
}

// An apply that reaches the evidence bucket stores the pending record of an
// earlier run unchanged except for uploadedLate, and its own aborted record;
// one that does not reach it leaves both pending.
func TestApplyUploadsPendingRecords(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	log := &stageLog{}
	r := e.runApply(fakeStages(log, 1))
	if r.code != exitInternal {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitInternal, r.stderr)
	}
	keys := e.store.Keys("officina-evidence", "records/lab1/")
	var late map[string]any
	for _, k := range keys {
		if strings.HasSuffix(k, "/"+pendingRunID+".json") {
			if err := json.Unmarshal(e.store.Latest("officina-evidence", k).Body, &late); err != nil {
				t.Fatal(err)
			}
		}
	}
	if late == nil {
		t.Fatalf("the pending record was not stored: keys %v", keys)
	}
	if h, _ := late["header"].(map[string]any); h["uploadedLate"] != true {
		t.Errorf("stored pending record without uploadedLate: %v", h)
	}
	if len(keys) != 2 {
		t.Errorf("records stored %v, want the pending one and this run's aborted one", keys)
	}
	if _, err := os.Stat(filepath.Join(e.state, "pending-upload", pendingRunID+".json")); !os.IsNotExist(err) {
		t.Errorf("the stored pending record is still on the state volume: %v", err)
	}
	for _, w := range e.store.Writes() {
		if w.Bucket == "officina-evidence" && w.Header.Get("X-Amz-Object-Lock-Mode") != "COMPLIANCE" {
			t.Errorf("record %s stored without COMPLIANCE retention", w.Key)
		}
	}

	e2 := newLabEnv(t, "zero-change", false)
	e2.store.SetUnavailable(true)
	if r := e2.runApply(fakeStages(&stageLog{}, 1)); r.code != exitInternal {
		t.Fatalf("unreachable bucket: exit %d", r.code)
	}
	e2.requirePendingRecordKept()
	if recs := e2.newPendingRecords(); len(recs) != 1 {
		t.Errorf("the run's aborted record was not kept pending: %v", recs)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo/buildinfotest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// storeInstallRecord stores an evidence record of an earlier run in the
// evidence bucket, with the given configuration hash and outcome.
func storeInstallRecord(t *testing.T, e *labEnv, key, configHash, result string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(recordsDir, "evidence-valid.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	h := doc["header"].(map[string]any)
	h["configHash"] = configHash
	h["gitRevision"] = buildinfotest.Revision
	if result == "aborted" {
		doc["outcome"] = map[string]any{"result": "aborted", "stageReached": 3, "exitCode": 8, "reason": "mirroring failed"}
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	e.store.Put("officina-evidence", key, body)
}

// runConfigHash is the configuration hash every plan of the lab reports.
func runConfigHash(t *testing.T, e *labEnv) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.root, "etc/officina/lab.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func gitOpsDrift(p planner.Plan) int {
	n := 0
	for _, d := range p.Drift {
		if d.Layer == planner.LayerGitOps {
			n++
		}
	}
	return n
}

// plan decides drift against the newest completed installation record in
// the evidence bucket: an out-of-sync Application is drift only when the
// configuration and revision are those of that installation.
func TestPlanDecidesDriftAgainstTheLatestStoredRecord(t *testing.T) {
	const (
		older  = "records/lab1/2026/09/01JA0000000000000000000000.json"
		newer  = "records/lab1/2026/10/01JBQ00000000000000000000A.json"
		latest = "records/lab1/2026/10/01JBQ00000000000000000000B.json"
	)
	other := "sha256:" + strings.Repeat("e", 64)

	cases := []struct {
		name    string
		records func(e *labEnv)
		gitops  int
	}{
		{"no stored record", func(*labEnv) {}, 1},
		{"latest installation with this configuration", func(e *labEnv) {
			storeInstallRecord(t, e, older, other, "completed")
			storeInstallRecord(t, e, newer, runConfigHash(t, e), "completed")
		}, 1},
		{"latest installation with another configuration", func(e *labEnv) {
			storeInstallRecord(t, e, older, runConfigHash(t, e), "completed")
			storeInstallRecord(t, e, newer, other, "completed")
		}, 0},
		{"an aborted run is not an installation", func(e *labEnv) {
			storeInstallRecord(t, e, newer, other, "completed")
			storeInstallRecord(t, e, latest, runConfigHash(t, e), "aborted")
		}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newLabEnv(t, "drift", false)
			tc.records(e)
			r := e.run("plan", "--operator", "jdoe", "--output", "json")
			if r.code != exitOK {
				t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
			}
			p := planJSON(t, r)
			if got := gitOpsDrift(p); got != tc.gitops {
				t.Errorf("GitOps drift %d, want %d: %v", got, tc.gitops, p.Drift)
			}
			if len(p.Drift)-gitOpsDrift(p) != 1 {
				t.Errorf("infrastructure drift is drift whatever the baseline: %v", p.Drift)
			}
			for _, c := range p.GitOps.Changes {
				reverts := strings.HasPrefix(c.Reason, "drift")
				if reverts != (tc.gitops > 0) {
					t.Errorf("GitOps change %v: reason does not follow the baseline", c)
				}
				if tc.gitops == 0 && c.Reason != planner.ReasonSinceLastInstall {
					t.Errorf("GitOps change %v: reason %q, want %q", c, c.Reason, planner.ReasonSinceLastInstall)
				}
			}
			if p.ChangeCount != 2 {
				t.Errorf("changes %d, want 2", p.ChangeCount)
			}
		})
	}
}

// plan reads records only: it never writes under records/, and an evidence
// bucket that does not answer leaves the plan without a baseline instead of
// failing it.
func TestPlanReadsRecordsOnly(t *testing.T) {
	e := newLabEnv(t, "drift", false)
	storeInstallRecord(t, e, "records/lab1/2026/10/01JBQ00000000000000000000A.json", "sha256:"+strings.Repeat("e", 64), "completed")
	r := e.run("plan", "--operator", "jdoe", "--output", "json")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	read := false
	for _, q := range e.store.Requests() {
		if q.Method == "GET" && q.Bucket == "officina-evidence" && strings.HasPrefix(q.Key, "records/lab1/") {
			read = true
		}
	}
	if !read {
		t.Error("plan did not read the stored installation record")
	}
	for _, w := range e.store.Writes() {
		if strings.Contains(w.Key, "records/") {
			t.Errorf("plan wrote %s %s", w.Method, w.Key)
		}
	}

	e = newLabEnv(t, "drift", false)
	e.store.SetUnavailable(true)
	r = e.run("plan", "--operator", "jdoe", "--output", "json")
	if r.code != exitOK {
		t.Fatalf("unreachable bucket: exit %d; stderr %s", r.code, r.stderr)
	}
	if p := planJSON(t, r); gitOpsDrift(p) != 1 {
		t.Errorf("without a baseline nothing is reclassified: %v", p.Drift)
	}
}

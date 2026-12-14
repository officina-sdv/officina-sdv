// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package summary_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
)

// A job's summary starts with "changes: <n>" and lists every changed object
// by its stable name, sorted, so that two runs can be compared line by line.
func TestSummaryListsObjectsByStableName(t *testing.T) {
	var s summary.Summary
	s.Add(summary.Secret, "kv/officina/sso/harbor", summary.Updated)
	s.Add(summary.Client, "officina/argo-workflows", summary.Created)
	s.Add(summary.Group, "/officina-admin", summary.Created)
	s.Add(summary.Role, "officina-auditor", summary.Created)
	if s.Changes() != 4 {
		t.Errorf("changes %d, want 4", s.Changes())
	}
	var b bytes.Buffer
	if err := s.Write(&b); err != nil {
		t.Fatal(err)
	}
	want := "changes: 4\n" +
		"  created client officina/argo-workflows\n" +
		"  created group /officina-admin\n" +
		"  created role officina-auditor\n" +
		"  updated secret kv/officina/sso/harbor\n"
	if b.String() != want {
		t.Errorf("summary\n%s\nwant\n%s", b.String(), want)
	}
}

// A second run that changes nothing prints exactly "changes: 0".
func TestEmptySummary(t *testing.T) {
	var s summary.Summary
	var b bytes.Buffer
	if err := s.Write(&b); err != nil {
		t.Fatal(err)
	}
	if b.String() != "changes: 0\n" || s.Changes() != 0 || len(s.Objects()) != 0 {
		t.Errorf("empty summary %q", b.String())
	}
}

// The same change of the same object counts once; another action on it is
// another change.
func TestSummaryCountsEachChangeOnce(t *testing.T) {
	var s summary.Summary
	s.Add(summary.User, "officina-audit-collector", summary.Created)
	s.Add(summary.User, "officina-audit-collector", summary.Created)
	s.Add(summary.Key, "officina-audit-collector", summary.Created)
	if s.Changes() != 2 {
		t.Errorf("changes %d, want 2: %v", s.Changes(), s.Objects())
	}
}

// Summaries of the steps of one job add up.
func TestSummaryMerge(t *testing.T) {
	var a, b summary.Summary
	a.Add(summary.Bucket, "officina-evidence", summary.Created)
	b.Add(summary.Policy, "officina-admin", summary.Updated)
	b.Add(summary.Bucket, "officina-evidence", summary.Created)
	a.Merge(&b)
	if a.Changes() != 2 {
		t.Errorf("merged changes %d, want 2", a.Changes())
	}
	got := a.Objects()
	if got[0].Kind != summary.Bucket || got[1].Kind != summary.Policy {
		t.Errorf("objects not sorted by kind: %v", got)
	}
	if got[0].String() != "created bucket officina-evidence" {
		t.Errorf("object string %q", got[0].String())
	}
}

// Generated identifiers are not stable names: an object named by one is
// listed without it and Write reports the mistake, so a job never prints an
// internal ID that changes from lab to lab.
func TestSummaryRefusesGeneratedIdentifiers(t *testing.T) {
	for _, name := range []string{
		"3f1c2b9e-8a4d-4c1e-9f2a-0b1c2d3e4f5a",
		"officina/3f1c2b9e-8a4d-4c1e-9f2a-0b1c2d3e4f5a",
		"",
	} {
		var s summary.Summary
		s.Add(summary.Client, name, summary.Updated)
		var b bytes.Buffer
		err := s.Write(&b)
		if err == nil {
			t.Errorf("name %q accepted", name)
		}
		if name != "" && strings.Contains(b.String(), "3f1c2b9e") {
			t.Errorf("generated identifier printed: %q", b.String())
		}
		if !strings.HasPrefix(b.String(), "changes: 1\n") {
			t.Errorf("summary without its change count: %q", b.String())
		}
	}
}

// A summary never carries a value: objects are named, not shown.
func TestSummaryHasNoValues(t *testing.T) {
	var s summary.Summary
	s.Add(summary.Secret, "kv/officina/sso/harbor", summary.Rotated)
	for _, o := range s.Objects() {
		if o.Kind == "" || o.Name == "" || o.Action == "" {
			t.Errorf("incomplete object %+v", o)
		}
	}
	if got := s.Objects()[0].String(); got != "rotated secret kv/officina/sso/harbor" {
		t.Errorf("object %q", got)
	}
}

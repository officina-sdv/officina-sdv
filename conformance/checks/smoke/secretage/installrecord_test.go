// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package secretage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// storedRecords is an evidence bucket of current record versions by key.
type storedRecords struct {
	objs map[string]string
	gets []string
	err  error
}

func (r *storedRecords) ListVersions(_ context.Context, bucket, prefix string) ([]labkit.Version, error) {
	if r.err != nil {
		return nil, r.err
	}
	var out []labkit.Version
	for k := range r.objs {
		if bucket == labkit.EvidenceBucket && strings.HasPrefix(k, prefix) {
			out = append(out, labkit.Version{Key: k, VersionID: "v1", IsLatest: true})
		}
	}
	// Listing order is the store's, not the keys'.
	slices.SortFunc(out, func(a, b labkit.Version) int { return strings.Compare(b.Key, a.Key) })
	return out, nil
}

func (r *storedRecords) Get(_ context.Context, _ string, key, _ string) (labkit.ObjectState, error) {
	r.gets = append(r.gets, key)
	return labkit.ObjectState{Body: []byte(r.objs[key])}, nil
}

// record is an installation record with the given stage starts.
func record(stages ...string) string {
	var parts []string
	for _, s := range stages {
		name, at, _ := strings.Cut(s, "@")
		parts = append(parts, fmt.Sprintf(`{"name":%q,"startedAt":%q,"endedAt":%q}`, name, at, at))
	}
	return `{"recordId":"r","timings":{"stages":[` + strings.Join(parts, ",") + `]}}`
}

// harbor-admin must have been rotated after the deployer generated it, at
// stage 3 of the install: the stage-3 start of the lab's oldest stored record
// that has one (a run that stopped before stage 3 has none). On a first
// install no record is stored yet and it is this run's stage-3 start, which
// the deployer passes to the suite. Without either, or when the records
// cannot be read, the part is unavailable and says why.
func TestStage3StartOfTheInstall(t *testing.T) {
	ctx := context.Background()
	t1 := "2026-11-20T09:00:00Z"
	r := &storedRecords{objs: map[string]string{
		"records/lab1/2026/11/01JAAA.json":  record("stage1@2026-11-19T08:00:00Z"),
		"records/lab1/2026/11/01JBBB.json":  record("stage1@2026-11-20T08:00:00Z", "stage3@"+t1),
		"records/lab1/2026/11/01JCCC.json":  record("stage3@2026-11-25T09:00:00Z"),
		"records/lab10/2026/11/01J000.json": record("stage3@2026-11-01T09:00:00Z"),
	}}
	run := time.Date(2026, 11, 26, 9, 35, 0, 0, time.UTC)
	s := &LabSource{Lab: "lab1", Records: r, RunStage3: run}
	got, err := s.Stage3StartedAt(ctx)
	if err != nil || !got.Equal(time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("stage-3 start %s, %v, want %s (oldest record with stage 3)", got, err, t1)
	}
	if !slices.Equal(r.gets, []string{"records/lab1/2026/11/01JAAA.json", "records/lab1/2026/11/01JBBB.json"}) {
		t.Errorf("read %v, want the oldest records up to the first with stage 3", r.gets)
	}

	// First install: no record stored yet.
	s = &LabSource{Lab: "lab1", Records: &storedRecords{objs: map[string]string{}}, RunStage3: run}
	if got, err := s.Stage3StartedAt(ctx); err != nil || !got.Equal(run) {
		t.Errorf("first install: %s, %v, want this run's stage-3 start %s", got, err, run)
	}

	// Neither a record nor this run's start.
	s = &LabSource{Lab: "lab1", Records: &storedRecords{objs: map[string]string{
		"records/lab1/2026/11/01JAAA.json": record("stage1@2026-11-19T08:00:00Z"),
	}}}
	if _, err := s.Stage3StartedAt(ctx); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "stage-3 start") {
		t.Errorf("no stage-3 start: %v", err)
	}

	// The records cannot be read: unavailable with the reason, even with
	// this run's start (the lab may not be on its first install).
	s = &LabSource{Lab: "lab1", RecordsErr: errors.New("assume role export-reader: status 403"), RunStage3: run}
	if _, err := s.Stage3StartedAt(ctx); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "status 403") {
		t.Errorf("records unreadable: %v", err)
	}
	s = &LabSource{Lab: "lab1", Records: &storedRecords{err: errors.New("list: status 500")}, RunStage3: run}
	if _, err := s.Stage3StartedAt(ctx); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "status 500") {
		t.Errorf("listing refused: %v", err)
	}
}

// The deployer passes this run's stage-3 start as an option in RFC 3339.
func TestRunStage3FromTheOption(t *testing.T) {
	if got, err := runStage3("2026-11-26T09:35:00Z"); err != nil || !got.Equal(time.Date(2026, 11, 26, 9, 35, 0, 0, time.UTC)) {
		t.Errorf("option: %s, %v", got, err)
	}
	if got, err := runStage3(""); err != nil || !got.IsZero() {
		t.Errorf("no option: %s, %v", got, err)
	}
	if _, err := runStage3("yesterday"); err == nil {
		t.Error("an invalid option was accepted")
	}
}

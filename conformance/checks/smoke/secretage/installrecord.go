// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package secretage

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// OptionStage3StartedAt names this run's stage-3 start (RFC 3339), which
// apply passes to the suite: on a first install no record is stored yet.
const OptionStage3StartedAt = "stage3-started-at"

// stage3Name is the name of stage 3 in a record's timings.
const stage3Name = "stage3"

// maxRecordReads bounds the records read, oldest first, to find the
// install's stage-3 start.
const maxRecordReads = 50

// RecordReader reads the evidence bucket (labkit.S3 as export-reader on a
// lab).
type RecordReader interface {
	ListVersions(ctx context.Context, bucket, prefix string) ([]labkit.Version, error)
	Get(ctx context.Context, bucket, key, versionID string) (labkit.ObjectState, error)
}

// runStage3 parses the option with this run's stage-3 start; empty is none.
func runStage3(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, fmt.Errorf("option %s: %w", OptionStage3StartedAt, err)
	}
	return t, nil
}

// Stage3StartedAt implements Source: the stage-3 start of the install,
// which generated harbor-admin. It is that of the lab's oldest stored
// record with a stage-3 timing; when no stored record has one (a first
// install), it is this run's stage-3 start. The records are read oldest
// first, at most maxRecordReads of them.
func (s *LabSource) Stage3StartedAt(ctx context.Context) (time.Time, error) {
	if s.Records == nil {
		if s.RecordsErr != nil {
			return time.Time{}, fmt.Errorf("%w: installation records: %w", ErrUnavailable, s.RecordsErr)
		}
		return time.Time{}, needs("the installation records")
	}
	prefix := "records/" + s.Lab + "/"
	vs, err := s.Records.ListVersions(ctx, labkit.EvidenceBucket, prefix)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: installation records: %w", ErrUnavailable, err)
	}
	var keys []string
	for _, v := range vs {
		if v.IsLatest && !v.DeleteMarker && strings.HasPrefix(v.Key, prefix) && strings.HasSuffix(v.Key, ".json") {
			keys = append(keys, v.Key)
		}
	}
	// Keys sort by month and run ULID: the oldest first.
	sort.Strings(keys)
	for i, key := range keys {
		if i == maxRecordReads {
			return time.Time{}, fmt.Errorf("%w: no stage-3 start in the oldest %d installation records", ErrUnavailable, maxRecordReads)
		}
		obj, err := s.Records.Get(ctx, labkit.EvidenceBucket, key, "")
		if err != nil {
			return time.Time{}, fmt.Errorf("%w: installation record %s: %w", ErrUnavailable, key, err)
		}
		var rec labkit.EvidenceRecord
		if err := json.Unmarshal(obj.Body, &rec); err != nil {
			return time.Time{}, fmt.Errorf("%w: installation record %s: %w", ErrUnavailable, key, err)
		}
		for _, st := range rec.Timings.Stages {
			if st.Name != stage3Name {
				continue
			}
			t, err := time.Parse(time.RFC3339Nano, st.StartedAt)
			if err != nil {
				return time.Time{}, fmt.Errorf("%w: installation record %s: stage-3 start: %w", ErrUnavailable, key, err)
			}
			return t, nil
		}
	}
	if !s.RunStage3.IsZero() {
		return s.RunStage3, nil
	}
	return time.Time{}, needs("the stage-3 start in the installation record (no stored record has one and this run has none)")
}

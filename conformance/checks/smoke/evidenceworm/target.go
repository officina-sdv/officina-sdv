// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidenceworm

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Sources of the attacked installation record.
const (
	// SourceThisRun is the record of the apply that this smoke run follows.
	SourceThisRun = "this-run"
	// SourcePreviousApply is the previous apply's record, when the check runs
	// inside apply (whose own record is written after the smoke suite).
	SourcePreviousApply = "previous-apply"
	// NotApplicableFirstInstall marks the first apply, when no record is stored.
	NotApplicableFirstInstall = "first-install"
)

// ErrNoRecord reports that no installation record of the lab is stored,
// outside apply, where one must exist.
var ErrNoRecord = errors.New("no installation evidence record of the lab is stored")

// ObjectVersion is one entry of a versioned object listing.
type ObjectVersion struct {
	Key          string
	VersionID    string
	LastModified time.Time
	IsLatest     bool
	DeleteMarker bool
}

// RecordTarget is the installation record the check attacks.
type RecordTarget struct {
	Key           string `json:"key,omitempty"`
	VersionID     string `json:"versionId,omitempty"`
	Source        string `json:"source,omitempty"`
	NotApplicable string `json:"notApplicable,omitempty"`
}

// recordPrefix is the key prefix of a lab's installation records.
func recordPrefix(lab string) string { return "records/" + lab + "/" }

func isRecordKey(lab, key string) bool {
	return strings.HasPrefix(key, recordPrefix(lab)) && strings.HasSuffix(key, ".json")
}

// ChooseRecord picks the newest stored installation record of the lab from a
// versioned listing: the greatest key (keys hold the month and the run's
// ULID, so they sort by run), then the latest modification time, among the
// current versions that are not delete markers. Inside apply the record is
// the previous apply's and none on the first install is not a failure;
// outside apply it is this run's record and must exist.
func ChooseRecord(lab string, inApply bool, objects []ObjectVersion) (RecordTarget, error) {
	var candidates []ObjectVersion
	for _, o := range objects {
		if o.IsLatest && !o.DeleteMarker && isRecordKey(lab, o.Key) {
			candidates = append(candidates, o)
		}
	}
	if len(candidates) == 0 {
		if inApply {
			return RecordTarget{NotApplicable: NotApplicableFirstInstall}, nil
		}
		return RecordTarget{}, ErrNoRecord
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Key != candidates[j].Key {
			return candidates[i].Key > candidates[j].Key
		}
		return candidates[i].LastModified.After(candidates[j].LastModified)
	})
	source := SourceThisRun
	if inApply {
		source = SourcePreviousApply
	}
	return RecordTarget{Key: candidates[0].Key, VersionID: candidates[0].VersionID, Source: source}, nil
}

// CurrentDeleteMarkers lists the lab's record keys whose current version is a
// delete marker.
func CurrentDeleteMarkers(lab string, objects []ObjectVersion) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, o := range objects {
		if o.IsLatest && o.DeleteMarker && strings.HasPrefix(o.Key, recordPrefix(lab)) && !seen[o.Key] {
			seen[o.Key] = true
			out = append(out, o.Key)
		}
	}
	sort.Strings(out)
	return out
}

// Put is a write the check intends to send.
type Put struct {
	Key         string
	IfMatch     string
	IfNoneMatch string
}

// GuardPut refuses every write to records/ that is not conditional on the
// key being absent (If-None-Match: *): an unconditional or If-Match write
// would add a locked version to an installation record.
func GuardPut(p Put) error {
	if strings.HasPrefix(p.Key, "records/") && (p.IfNoneMatch != "*" || p.IfMatch != "") {
		return fmt.Errorf("refusing a write to %s that is not conditional on If-None-Match: *", p.Key)
	}
	return nil
}

// VersionDelete deletes one version of an object.
type VersionDelete struct {
	Key       string
	VersionID string
}

// MarkerDeletes turns the delete markers the check created into deletions by
// version ID, so that each key's previous version is current again.
func MarkerDeletes(markers []ObjectVersion) ([]VersionDelete, error) {
	out := make([]VersionDelete, 0, len(markers))
	for _, m := range markers {
		if !m.DeleteMarker {
			return nil, fmt.Errorf("%s version %s is not a delete marker", m.Key, m.VersionID)
		}
		if m.VersionID == "" {
			return nil, fmt.Errorf("delete marker of %s has no version ID", m.Key)
		}
		out = append(out, VersionDelete{Key: m.Key, VersionID: m.VersionID})
	}
	return out, nil
}

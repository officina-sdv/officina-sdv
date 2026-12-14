// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidenceworm

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)

func current(key, version string, modified time.Time) ObjectVersion {
	return ObjectVersion{Key: key, VersionID: version, LastModified: modified, IsLatest: true}
}

func TestChooseNewestRecordByKey(t *testing.T) {
	objs := []ObjectVersion{
		current("records/lab1/2026/10/01M5ZZZZZZZZZZZZZZZZZZZZZZ.json", "v1", t0.Add(-48*time.Hour)),
		current("records/lab1/2026/11/01M6A00000000000000000000.json", "v2", t0),
		// Uploaded late: an older run, stored after the newest one.
		current("records/lab1/2026/09/01M4ZZZZZZZZZZZZZZZZZZZZZZ.json", "v3", t0.Add(time.Hour)),
	}
	got, err := ChooseRecord("lab1", false, objs)
	if err != nil {
		t.Fatal(err)
	}
	want := RecordTarget{Key: "records/lab1/2026/11/01M6A00000000000000000000.json", VersionID: "v2", Source: SourceThisRun}
	if got != want {
		t.Errorf("ChooseRecord = %+v, want %+v", got, want)
	}
}

func TestChooseRecordTieBreaksOnLastModified(t *testing.T) {
	key := "records/lab1/2026/11/01M6A00000000000000000000.json"
	objs := []ObjectVersion{
		{Key: key, VersionID: "old", LastModified: t0.Add(-time.Hour)},
		current(key, "new", t0),
	}
	got, err := ChooseRecord("lab1", false, objs)
	if err != nil {
		t.Fatal(err)
	}
	if got.VersionID != "new" {
		t.Errorf("VersionID = %s, want the current version", got.VersionID)
	}
}

func TestChooseRecordInsideApplyIsThePreviousApply(t *testing.T) {
	objs := []ObjectVersion{current("records/lab1/2026/10/01M5ZZZZZZZZZZZZZZZZZZZZZZ.json", "v1", t0)}
	got, err := ChooseRecord("lab1", true, objs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != SourcePreviousApply || got.NotApplicable != "" {
		t.Errorf("ChooseRecord inside apply = %+v, want source %s", got, SourcePreviousApply)
	}
}

func TestChooseRecordFirstInstall(t *testing.T) {
	got, err := ChooseRecord("lab1", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.NotApplicable != NotApplicableFirstInstall || got.Key != "" {
		t.Errorf("ChooseRecord with no record inside apply = %+v, want notApplicable %s", got, NotApplicableFirstInstall)
	}
}

func TestNoRecordOutsideApplyIsAnError(t *testing.T) {
	if _, err := ChooseRecord("lab1", false, nil); !errors.Is(err, ErrNoRecord) {
		t.Errorf("ChooseRecord outside apply with no record: error %v, want ErrNoRecord", err)
	}
}

func TestChooseRecordIgnoresOtherLabsMarkersAndOtherObjects(t *testing.T) {
	objs := []ObjectVersion{
		current("records/lab2/2026/11/01M7000000000000000000000.json", "other-lab", t0),
		current("records/lab10/2026/11/01M7000000000000000000000.json", "prefix-lab", t0),
		{Key: "records/lab1/2026/11/01M6Z00000000000000000000.json", VersionID: "marker", LastModified: t0, IsLatest: true, DeleteMarker: true},
		current("smoke/01M6Z00000000000000000000", "smoke", t0),
		current("records/lab1/2026/11/notes.txt", "txt", t0),
		current("records/lab1/2026/10/01M5000000000000000000000.json", "v1", t0.Add(-time.Hour)),
	}
	got, err := ChooseRecord("lab1", false, objs)
	if err != nil {
		t.Fatal(err)
	}
	if got.VersionID != "v1" {
		t.Errorf("ChooseRecord = %+v, want version v1 of lab1", got)
	}
}

func TestCurrentDeleteMarkers(t *testing.T) {
	objs := []ObjectVersion{
		{Key: "records/lab1/2026/11/a.json", VersionID: "m1", IsLatest: true, DeleteMarker: true},
		{Key: "records/lab1/2026/11/b.json", VersionID: "m2", IsLatest: false, DeleteMarker: true},
		current("records/lab1/2026/11/b.json", "v2", t0),
		{Key: "records/lab2/2026/11/c.json", VersionID: "m3", IsLatest: true, DeleteMarker: true},
	}
	got := CurrentDeleteMarkers("lab1", objs)
	if want := []string{"records/lab1/2026/11/a.json"}; !reflect.DeepEqual(got, want) {
		t.Errorf("CurrentDeleteMarkers = %v, want %v", got, want)
	}
}

func TestNeverUnconditionalPutToRecords(t *testing.T) {
	cases := []struct {
		put Put
		ok  bool
	}{
		{Put{Key: "records/lab1/2026/11/a.json"}, false},
		{Put{Key: "records/lab1/2026/11/a.json", IfMatch: "\"etag\""}, false},
		{Put{Key: "records/lab1/2026/11/a.json", IfNoneMatch: "\"etag\""}, false},
		{Put{Key: "records/lab1/2026/11/a.json", IfNoneMatch: "*"}, true},
		{Put{Key: "smoke/01M6A"}, true},
	}
	for _, c := range cases {
		err := GuardPut(c.put)
		if (err == nil) != c.ok {
			t.Errorf("GuardPut(%+v) error = %v, want ok=%v", c.put, err, c.ok)
		}
	}
}

func TestMarkerDeletesUseVersionIDs(t *testing.T) {
	markers := []ObjectVersion{
		{Key: "smoke/01M6A", VersionID: "m1", DeleteMarker: true},
		{Key: "records/lab1/2026/11/a.json", VersionID: "m2", DeleteMarker: true},
	}
	got, err := MarkerDeletes(markers)
	if err != nil {
		t.Fatal(err)
	}
	want := []VersionDelete{{Key: "smoke/01M6A", VersionID: "m1"}, {Key: "records/lab1/2026/11/a.json", VersionID: "m2"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("MarkerDeletes = %v, want %v", got, want)
	}
	if _, err := MarkerDeletes([]ObjectVersion{{Key: "smoke/01M6A", DeleteMarker: true}}); err == nil {
		t.Error("MarkerDeletes accepted a marker without a version ID")
	}
	if _, err := MarkerDeletes([]ObjectVersion{{Key: "smoke/01M6A", VersionID: "v1"}}); err == nil {
		t.Error("MarkerDeletes accepted an object version that is not a delete marker")
	}
}

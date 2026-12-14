// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package destroy_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/destroy"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
)

// repeatSteps are the steps of a destroy that may find the export of an
// earlier destroy of the same installation.
func (r *recorder) repeatSteps(previous string, checkErr error) destroy.Steps {
	s := r.steps()
	s.PreviousExport = func(context.Context) (string, bool) {
		r.calls = append(r.calls, "previous")
		return previous, previous != ""
	}
	s.CheckExport = func(_ context.Context, root string) error {
		r.calls = append(r.calls, "check "+root)
		return checkErr
	}
	s.RecordExport = func(_ context.Context, res evidence.ExportResult) error {
		r.calls = append(r.calls, "record "+res.Root)
		return nil
	}
	return s
}

// The verified export is recorded after its destroy event and before the
// reset, so that a destroy repeated after a failed reset can find it.
func TestDestroyRecordsTheExportBeforeTheReset(t *testing.T) {
	r := &recorder{resetErr: errors.New("server unreachable")}
	_, err := destroy.Run(context.Background(), request(), r.repeatSteps("", nil))
	if err == nil || code(t, err) != 1 {
		t.Fatalf("error %v, want exit 1", err)
	}
	want := []string{"previous", "upload-pending", "export", "verify", "event", "record officina-export-lab1-01RUN", "reset"}
	if !slices.Equal(r.calls, want) {
		t.Errorf("calls %v, want %v", r.calls, want)
	}
}

// A second destroy after a failed reset reuses the recorded export when its
// manifest still verifies: no upload, export or verification against the
// object store, which may be gone, and the reset runs.
func TestDestroyReusesAVerifiedExport(t *testing.T) {
	r := &recorder{}
	rep, err := destroy.Run(context.Background(), request(), r.repeatSteps("officina-export-lab1-01FIRST", nil))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"previous", "check officina-export-lab1-01FIRST", "reset", "delete-install-state"}
	if !slices.Equal(r.calls, want) {
		t.Errorf("calls %v, want %v", r.calls, want)
	}
	if !rep.Reused || rep.Export.Root != "officina-export-lab1-01FIRST" {
		t.Errorf("report %+v, want the reused export", rep)
	}
}

// An export whose manifest no longer verifies is not reused: destroy
// exports and verifies again from the object store.
func TestDestroyExportsAgainWhenTheRecordedExportChanged(t *testing.T) {
	r := &recorder{}
	rep, err := destroy.Run(context.Background(), request(), r.repeatSteps("officina-export-lab1-01FIRST", errors.New("MANIFEST.sha256: checksum differs")))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"previous", "check officina-export-lab1-01FIRST", "upload-pending", "export", "verify", "event",
		"record officina-export-lab1-01RUN", "reset", "delete-install-state"}
	if !slices.Equal(r.calls, want) {
		t.Errorf("calls %v, want %v", r.calls, want)
	}
	if rep.Reused || rep.NotReused == "" {
		t.Errorf("report %+v, want why the earlier export was not reused", rep)
	}
}

// The confirmation flags are checked before any earlier export is looked at.
func TestDestroyRepeatStillNeedsItsConfirmation(t *testing.T) {
	r := &recorder{}
	req := request()
	req.ConfirmLab = "lab2"
	if _, err := destroy.Run(context.Background(), req, r.repeatSteps("officina-export-lab1-01FIRST", nil)); err == nil || code(t, err) != 4 {
		t.Fatalf("error %v", err)
	}
	if len(r.calls) != 0 {
		t.Errorf("calls %v", r.calls)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/testsupport/fakes3"
)

// A pending record whose key is already stored (an earlier late upload that
// did not remove its file) is removed without a second object; an
// unavailable bucket keeps every pending file; a broken file stops the
// upload and stays.
func TestUploadPendingEdgeCases(t *testing.T) {
	f := newFixture(t)
	s := fakes3.New(t)
	s.CreateBucket("officina-evidence")
	r, _, data := build(t, f.completed())
	ctx := context.Background()
	dir := filepath.Join(f.stateDir, evidence.PendingDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, runID+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}

	s.SetUnavailable(true)
	keys, err := newUploader(t, s, f.stateDir, creds{}).UploadPending(ctx)
	var pending *evidence.PendingError
	if !errors.As(err, &pending) || len(keys) != 0 {
		t.Fatalf("unavailable bucket: %v %v", keys, err)
	}
	if files, _ := evidence.Pending(f.stateDir); len(files) != 1 {
		t.Errorf("pending files %v", files)
	}

	s.SetUnavailable(false)
	s.Put("officina-evidence", r.ObjectKey(), []byte("stored earlier"))
	keys, err = newUploader(t, s, f.stateDir, creds{}).UploadPending(ctx)
	if err != nil || len(keys) != 1 {
		t.Fatalf("already stored: %v %v", keys, err)
	}
	if files, _ := evidence.Pending(f.stateDir); len(files) != 0 {
		t.Errorf("pending file kept: %v", files)
	}
	if string(s.Latest("officina-evidence", r.ObjectKey()).Body) != "stored earlier" {
		t.Error("an existing record was overwritten")
	}

	if err := os.WriteFile(filepath.Join(dir, "01JBQ5X3Z9K8M2N4P6R7T0V1W3.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newUploader(t, s, f.stateDir, creds{}).UploadPending(ctx); err == nil {
		t.Error("an invalid pending record was uploaded")
	}
	if files, _ := evidence.Pending(f.stateDir); len(files) != 1 {
		t.Errorf("the invalid pending file was removed: %v", files)
	}

	// Without a retention the uploader refuses to write.
	u := newUploader(t, s, t.TempDir(), creds{})
	u.RetentionDays = 0
	r2, _, _ := build(t, f.aborted(2, 1, "stopped"))
	if err := u.Store(ctx, r2); err == nil {
		t.Error("stored without a retention")
	}
	if p, err := evidence.Parse(data); err != nil || p.RunID() != runID || p.Outcome().Result != evidence.ResultCompleted {
		t.Errorf("parse: %v", err)
	}
}

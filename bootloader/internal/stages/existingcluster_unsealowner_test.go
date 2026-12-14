// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// On a kind lab the key file is handed to OpenBao's user after stage 1 wrote
// it (uid and gid 100, mode 0400, as stage 1 places it on servers), so a
// later apply finds a key it may not read. That key is present: stage 1
// neither generates a new key and new shares nor fails, and leaves the file
// alone, whether the hand-over file is still there or was taken away.
func TestExistingClusterKeepsAKeyItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	for _, sharesKept := range []bool{true, false} {
		f := newExistingClusterFixture(t)
		if err := f.stage.Apply(context.Background()); err != nil {
			t.Fatal(err)
		}
		handover, _, err := openbao.FindUnsealShares(f.stateDir)
		if err != nil || handover == "" {
			t.Fatalf("hand-over file %q: %v", handover, err)
		}
		if !sharesKept {
			if err := os.Remove(handover); err != nil {
				t.Fatal(err)
			}
		}
		keyFile := filepath.Join(f.stateDir, stages.ExistingClusterUnsealDir, stages.UnsealKeyFile)
		// What the deployer's user sees of a file owned by another user with
		// mode 0400.
		if err := os.Chmod(keyFile, 0); err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(keyFile)
		if err != nil {
			t.Fatal(err)
		}
		changes, err := f.stage.Changes(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range changes {
			if c.Resource == "file/"+stages.ExistingClusterUnsealDir+"/"+stages.UnsealKeyFile {
				t.Errorf("shares kept %v: the unreadable key is planned as a new key", sharesKept)
			}
		}
		if err := f.stage.Apply(context.Background()); err != nil {
			t.Errorf("shares kept %v: apply with a key it cannot read: %v", sharesKept, err)
		}
		after, err := os.Stat(keyFile)
		if err != nil || after.Mode() != before.Mode() || after.ModTime() != before.ModTime() || after.Size() != before.Size() {
			t.Errorf("shares kept %v: the key file changed: %v %v", sharesKept, after, err)
		}
		path, _, err := openbao.FindUnsealShares(f.stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if sharesKept && path != handover || !sharesKept && path != "" {
			t.Errorf("shares kept %v: hand-over file %q after the second apply, want %q", sharesKept, path, map[bool]string{true: handover}[sharesKept])
		}
	}
}

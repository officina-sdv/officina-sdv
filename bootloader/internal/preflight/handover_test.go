// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
)

func handoverMessage(path string) string {
	return "hand-over file " + path + " is still on the state volume; move it offline and delete it"
}

func writeHandover(t *testing.T, stateDir, name string) string {
	t.Helper()
	dir := filepath.Join(stateDir, "handover")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("unseal-key shares\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHandoverWarnings(t *testing.T) {
	t.Run("no state directory content", func(t *testing.T) {
		w, err := preflight.HandoverWarnings(t.TempDir())
		if err != nil || len(w) != 0 {
			t.Fatalf("warnings %+v, err %v", w, err)
		}
	})
	t.Run("empty handover directory", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "handover"), 0o700); err != nil {
			t.Fatal(err)
		}
		w, err := preflight.HandoverWarnings(dir)
		if err != nil || len(w) != 0 {
			t.Fatalf("warnings %+v, err %v", w, err)
		}
	})
	t.Run("one warning per file", func(t *testing.T) {
		dir := t.TempDir()
		a := writeHandover(t, dir, "recovery-shares-01JBQ5X3Z9K8M2N4P6R7T0V1W2.txt")
		b := writeHandover(t, dir, "recovery-shares-01JBQ8E0F1G2H3J4K5M6N7P8Q9.txt")
		w, err := preflight.HandoverWarnings(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(w) != 2 {
			t.Fatalf("warnings: %+v", w)
		}
		got := map[string]bool{}
		for _, x := range w {
			if x.Name != "handover.present" {
				t.Errorf("name %q", x.Name)
			}
			got[x.Message] = true
		}
		for _, p := range []string{a, b} {
			if !got[handoverMessage(p)] {
				t.Errorf("no warning %q in %+v", handoverMessage(p), w)
			}
		}
	})
}

// The warning is part of the preflight report and never changes the exit status.
func TestHandoverWarningInReport(t *testing.T) {
	l := newLab(t)
	p := writeHandover(t, l.stateDir, "recovery-shares-01JBQ5X3Z9K8M2N4P6R7T0V1W2.txt")
	rep := l.run()
	w, ok := warning(rep, "handover.present")
	if !ok || w.Message != handoverMessage(p) {
		t.Fatalf("warnings: %+v", rep.Warnings)
	}
	if rep.ExitCode() != 0 || len(rep.ApplyBlockers) != 0 {
		t.Errorf("exit %d blockers %+v", rep.ExitCode(), rep.ApplyBlockers)
	}
	// The file itself is left untouched.
	if data, err := os.ReadFile(p); err != nil || string(data) != "unseal-key shares\n" {
		t.Errorf("hand-over file changed: %q %v", data, err)
	}

	l2 := newLab(t)
	rep = l2.run()
	if _, ok := warning(rep, "handover.present"); ok {
		t.Errorf("warning without a hand-over file: %+v", rep.Warnings)
	}
}

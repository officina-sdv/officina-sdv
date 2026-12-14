// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
)

// destroy stores the pending record first, exports and verifies both
// buckets into the export directory, adds the destroy event, resets the
// servers and deletes the installation record.
func TestDestroyExportsThenResets(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	e.store.Put("officina-audit", "audit/deployer/2026/10/29/01JBQ7A0B1C2D3E4F5G6H7J8K9.ndjson", []byte(`{"action":"deployer.run-start"}`+"\n"))
	e.writeState("install-state.json", []byte(`{"labName":"lab1","firstPlanAt":"2026-10-29T08:00:00Z"}`))
	r := e.run("destroy", "--operator", "jdoe", "--confirm-lab", "lab1", "--export-to", "/export")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if e.resets != 1 {
		t.Errorf("resets %d", e.resets)
	}
	if _, err := os.Stat(filepath.Join(e.state, "install-state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("install-state.json kept: %v", err)
	}
	if left, _ := evidence.Pending(e.state); len(left) != 0 {
		t.Errorf("pending records left: %v", left)
	}
	roots, _ := filepath.Glob(filepath.Join(e.root, "export", "officina-export-lab1-*"))
	if len(roots) != 1 {
		t.Fatalf("export directories %v", roots)
	}
	manifest, err := os.ReadFile(filepath.Join(roots[0], "MANIFEST.sha256")) //nolint:gosec // test export
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"evidence/records/", "audit/audit/deployer/", evidence.DestroyEventFile} {
		if !strings.Contains(string(manifest), want) {
			t.Errorf("manifest lacks %s:\n%s", want, manifest)
		}
	}
	if strings.Contains(r.stdout+r.stderr, "export-reader-secret") || strings.Contains(r.stdout+r.stderr, "evidence-writer-secret") {
		t.Error("a credential reached the output")
	}
}

// firstDestroyFails runs a destroy whose reset fails after the verified
// export, then makes the object store unreachable, as after a partial
// reset; it returns the export directory.
func firstDestroyFails(t *testing.T) (*labEnv, string) {
	t.Helper()
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	e.store.Put("officina-audit", "audit/deployer/2026/10/29/01JBQ7A0B1C2D3E4F5G6H7J8K9.ndjson", []byte(`{"action":"deployer.run-start"}`+"\n"))
	e.writeState("install-state.json", []byte(`{"labName":"lab1","firstPlanAt":"2026-10-29T08:00:00Z"}`))
	e.resetErr = errors.New("node2 unreachable")
	if r := e.run("destroy", "--operator", "jdoe", "--confirm-lab", "lab1", "--export-to", "/export"); r.code != exitInternal {
		t.Fatalf("first destroy: exit %d; stderr %s", r.code, r.stderr)
	}
	state, err := os.ReadFile(filepath.Join(e.state, "install-state.json")) //nolint:gosec // test state
	if err != nil || !strings.Contains(string(state), `"verifiedExport"`) {
		t.Fatalf("install-state.json %s, %v: want the verified export recorded", state, err)
	}
	roots, _ := filepath.Glob(filepath.Join(e.root, "export", "officina-export-lab1-*"))
	if len(roots) != 1 {
		t.Fatalf("export directories %v", roots)
	}
	e.resetErr = nil
	e.store.SetUnavailable(true)
	return e, roots[0]
}

// A second destroy after a failed reset reuses the export of the first one
// while its manifest verifies, without the object store.
func TestDestroyRepeatedAfterAFailedReset(t *testing.T) {
	e, root := firstDestroyFails(t)
	r := e.run("destroy", "--operator", "jdoe", "--confirm-lab", "lab1", "--export-to", "/export")
	if r.code != exitOK {
		t.Fatalf("second destroy: exit %d; stderr %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "export "+filepath.Base(root)+" reused (manifest verified)") {
		t.Errorf("stdout %q, want the reused export", r.stdout)
	}
	if e.resets != 2 {
		t.Errorf("resets %d", e.resets)
	}
	if _, err := os.Stat(filepath.Join(e.state, "install-state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("install-state.json kept: %v", err)
	}
	if roots, _ := filepath.Glob(filepath.Join(e.root, "export", "officina-export-lab1-*")); len(roots) != 1 {
		t.Errorf("export directories %v, want the first one only", roots)
	}
}

// A changed export is not reused; without the object store the second
// destroy then refuses and wipes nothing.
func TestDestroyDoesNotReuseAChangedExport(t *testing.T) {
	e, root := firstDestroyFails(t)
	records, _ := filepath.Glob(filepath.Join(root, "audit", "audit", "deployer", "*", "*", "*", "*", "*", "object"))
	if len(records) == 0 {
		t.Fatal("no exported audit object")
	}
	if err := os.WriteFile(records[0], []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := e.run("destroy", "--operator", "jdoe", "--confirm-lab", "lab1", "--export-to", "/export")
	if r.code != exitDestroyRefused || e.resets != 1 {
		t.Fatalf("exit %d, resets %d; stderr %s", r.code, e.resets, r.stderr)
	}
	if !strings.Contains(r.stderr, "not reused") {
		t.Errorf("stderr %q, want why the earlier export was not reused", r.stderr)
	}
	if _, err := os.Stat(filepath.Join(e.state, "install-state.json")); err != nil {
		t.Errorf("install-state.json removed: %v", err)
	}
}

// An export at the target that the installation record does not name (an
// earlier installation of a lab with the same name) is never reused.
func TestDestroyIgnoresAnUnrecordedExport(t *testing.T) {
	e, _ := firstDestroyFails(t)
	e.writeState("install-state.json", []byte(`{"labName":"lab1","firstPlanAt":"2026-10-31T08:00:00Z"}`))
	r := e.run("destroy", "--operator", "jdoe", "--confirm-lab", "lab1", "--export-to", "/export")
	if r.code != exitDestroyRefused || e.resets != 1 {
		t.Fatalf("exit %d, resets %d; stderr %s", r.code, e.resets, r.stderr)
	}
}

// The wrong lab name, or a reset that fails, wipes nothing more.
func TestDestroyRefusals(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	if r := e.run("destroy", "--operator", "jdoe", "--confirm-lab", "lab2", "--export-to", "/export"); r.code != exitDestroyRefused || e.resets != 0 {
		t.Fatalf("wrong lab: exit %d, resets %d; stderr %s", r.code, e.resets, r.stderr)
	}
	e.writeState("install-state.json", []byte(`{"labName":"lab1"}`))
	e.resetErr = errors.New("node2 unreachable")
	if r := e.run("destroy", "--operator", "jdoe", "--confirm-lab", "lab1", "--export-to", "/export"); r.code == exitOK {
		t.Fatal("a failed reset succeeded")
	}
	if _, err := os.Stat(filepath.Join(e.state, "install-state.json")); err != nil {
		t.Errorf("install-state.json removed after a failed reset: %v", err)
	}
}

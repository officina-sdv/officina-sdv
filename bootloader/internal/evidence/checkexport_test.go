// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
)

// completedExport writes a verified export with its destroy event, as the
// first destroy does before the reset, and returns the target, the root and
// the manifest's checksum.
func completedExport(t *testing.T) (evidence.DirTarget, string, string) {
	t.Helper()
	_, c, _ := labStore(t)
	target := evidence.DirTarget{Root: t.TempDir()}
	e := exporter(c, target)
	ctx := context.Background()
	res, err := e.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := e.Verify(ctx, res); err != nil || !v.Complete() {
		t.Fatalf("verification %+v, %v", v, err)
	}
	if err := e.AppendDestroyEvent(res, []byte(`{"action":"deployer.destroy"}`+"\n")); err != nil {
		t.Fatal(err)
	}
	sum, err := evidence.ManifestSha256(ctx, target, res.Root)
	if err != nil {
		t.Fatal(err)
	}
	return target, res.Root, sum
}

// An export written by an earlier destroy is reusable only while its
// manifest still verifies offline.
func TestCheckExport(t *testing.T) {
	ctx := context.Background()
	target, root, sum := completedExport(t)
	if err := evidence.CheckExport(ctx, target, root, sum); err != nil {
		t.Fatalf("a complete export does not check: %v", err)
	}
	dir := filepath.Join(target.Root, root)
	manifest, err := os.ReadFile(filepath.Join(dir, "MANIFEST.sha256")) //nolint:gosec // test export
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(manifest), "export.json") || strings.Contains(string(manifest), "MANIFEST.sha256") {
		t.Errorf("the manifest lists itself or export.json:\n%s", manifest)
	}

	cases := map[string]struct {
		change func(t *testing.T, dir string)
		sum    string
		want   string
	}{
		"changed object": {change: func(t *testing.T, dir string) {
			objects, _ := filepath.Glob(filepath.Join(dir, "evidence", "records", "lab1", "2026", "10", "01JBQ5X3Z9K8M2N4P6R7T0V1W2.json", "*", "object"))
			if len(objects) != 1 {
				t.Fatalf("exported record objects %v", objects)
			}
			write(t, objects[0], "{}")
		}, want: "evidence/records/lab1/2026/10/01JBQ5X3Z9K8M2N4P6R7T0V1W2.json/"},
		"removed destroy event": {change: func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "audit", "deployer-destroy.ndjson")); err != nil {
				t.Fatal(err)
			}
		}, want: "audit/deployer-destroy.ndjson"},
		"manifest rewritten": {change: func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "MANIFEST.sha256"), "")
		}, want: "MANIFEST.sha256"},
		"other recorded checksum": {sum: strings.Repeat("0", 64), want: "MANIFEST.sha256"},
		"incomplete verification": {change: func(t *testing.T, dir string) {
			data, _ := os.ReadFile(filepath.Join(dir, "export.json")) //nolint:gosec // test export
			write(t, filepath.Join(dir, "export.json"), strings.Replace(string(data), `"missing": []`, `"missing": ["officina-evidence/records/x@v1"]`, 1))
		}, want: "verification"},
		"no export": {change: func(t *testing.T, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		}, want: "MANIFEST.sha256"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			target, root, recorded := completedExport(t)
			if c.change != nil {
				c.change(t, filepath.Join(target.Root, root))
			}
			if c.sum != "" {
				recorded = c.sum
			}
			err := evidence.CheckExport(ctx, target, root, recorded)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %v, want one naming %s", err, c.want)
			}
		})
	}
}

func write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

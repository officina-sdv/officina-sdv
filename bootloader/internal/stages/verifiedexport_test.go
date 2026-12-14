// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// destroy records its verified export in the installation record just
// before the reset; a new install cycle forgets it.
func TestInstallStateRecordsTheVerifiedExport(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	s := stages.NewInstallStateStore(t.TempDir(), func() time.Time { return now })
	if _, err := s.RecordPlan("lab1", true); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkClusterCreated("lab1"); err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("a", 64)
	if err := s.MarkExported("lab1", stages.VerifiedExport{Target: "/export", Root: "officina-export-lab1-01RUN", ManifestSha256: sum}); err != nil {
		t.Fatal(err)
	}
	st, ok, err := s.Load()
	if err != nil || !ok {
		t.Fatalf("load: %v", err)
	}
	v := st.VerifiedExport
	if v == nil || v.Target != "/export" || v.Root != "officina-export-lab1-01RUN" || v.ManifestSha256 != sum || !v.ExportedAt.Equal(now) {
		t.Errorf("verified export %+v", v)
	}
	if st.ClusterCreatedAt == nil || st.FirstPlanAt == nil {
		t.Errorf("other fields lost: %+v", st)
	}
	if err := s.MarkExported("lab2", stages.VerifiedExport{Target: "/export", Root: "x", ManifestSha256: sum}); err == nil {
		t.Error("an export was recorded for another lab")
	}
	// A plan on fresh servers starts a new install cycle without it.
	if _, err := s.RecordPlan("lab1", true); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := s.Load(); st.VerifiedExport != nil {
		t.Errorf("a new install cycle kept the export %+v", st.VerifiedExport)
	}
}

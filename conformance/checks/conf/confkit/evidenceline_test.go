// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
)

const applyOutput = `officina-bootloader: stage 1 started
evidence record 01M6OLD0000000000000000000 uploading-late records/lab1/2026/10/01M6OLD0000000000000000000.json
evidence record 01M6OLD0000000000000000000 stored-late records/lab1/2026/10/01M6OLD0000000000000000000.json
evidence record 01M6OLDER00000000000000000 pending-late /var/lib/officina-bootloader/pending-upload/01M6OLDER00000000000000000.json
evidence recorded in the plan: no
evidence record 01M6NEW0000000000000000000 uploading records/lab1/2026/11/01M6NEW0000000000000000000.json
evidence record 01M6NEW0000000000000000000 stored records/lab1/2026/11/01M6NEW0000000000000000000.json
`

func TestParseEvidenceLines(t *testing.T) {
	lines := confkit.EvidenceLines([]byte(applyOutput))
	if len(lines) != 5 {
		t.Fatalf("%d lines, want 5: %+v", len(lines), lines)
	}
	if l := lines[2]; l.RunID != "01M6OLDER00000000000000000" || l.State != confkit.EvidencePending || !l.Late ||
		l.Path != "/var/lib/officina-bootloader/pending-upload/01M6OLDER00000000000000000.json" || l.Key != "" {
		t.Errorf("pending-late line %+v", l)
	}
	if l := lines[3]; l.State != confkit.EvidenceUploading || l.Late || l.Key != "records/lab1/2026/11/01M6NEW0000000000000000000.json" {
		t.Errorf("uploading line %+v", l)
	}
}

func TestRunEvidenceIsThisRunsFinalLine(t *testing.T) {
	l, ok := confkit.RunEvidence([]byte(applyOutput))
	if !ok || l.RunID != "01M6NEW0000000000000000000" || l.State != confkit.EvidenceStored || l.Late {
		t.Fatalf("run evidence %+v, %v", l, ok)
	}
	pending := "evidence record 01M6NEW0000000000000000000 uploading records/lab1/2026/11/01M6NEW0000000000000000000.json\n" +
		"evidence record 01M6NEW0000000000000000000 pending /var/lib/officina-bootloader/pending-upload/01M6NEW0000000000000000000.json\n"
	if l, ok := confkit.RunEvidence([]byte(pending)); !ok || l.State != confkit.EvidencePending || l.Path == "" {
		t.Errorf("pending run evidence %+v, %v", l, ok)
	}
	if _, ok := confkit.RunEvidence([]byte("evidence record 01M6OLD0000000000000000000 stored-late records/x.json\n")); ok {
		t.Error("a late record was taken for this run's record")
	}
}

func TestEvidenceUploadingMarksOnlyThisRun(t *testing.T) {
	for line, want := range map[string]bool{
		"evidence record 01M6NEW0000000000000000000 uploading records/lab1/2026/11/01M6NEW0000000000000000000.json":      true,
		"evidence record 01M6OLD0000000000000000000 uploading-late records/lab1/2026/10/01M6OLD0000000000000000000.json": false,
		"evidence record 01M6NEW0000000000000000000 stored records/lab1/2026/11/01M6NEW0000000000000000000.json":         false,
		"evidence recorded uploading": false,
	} {
		if got := confkit.IsEvidenceUploading(line); got != want {
			t.Errorf("IsEvidenceUploading(%q) = %v, want %v", line, got, want)
		}
	}
}

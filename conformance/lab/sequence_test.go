// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

const (
	seqDestroyDir = "officina-bootloader destroy --confirm-lab <lab name> --export-to <path>"
	seqDestroyS3  = "officina-bootloader destroy --confirm-lab <lab name> --export-to s3://<bucket>/<prefix> --export-credentials /run/secrets/officina/<credentials file>"
)

func writeRecord(t *testing.T, dir, name string, results ...checks.Result) string {
	t.Helper()
	rec := Record{APIVersion: recordAPIVersion, Kind: recordKind, RunID: name, Mode: ModeVerify, Verdict: "pass",
		Suites: []SuiteResult{{Suite: checks.SuiteConformance, Verdict: "pass", Checks: results}}}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name+".json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func scenario(name string, verdict checks.Verdict, forms ...string) checks.Result {
	return checks.Result{Name: name, Suite: checks.SuiteConformance, Verdict: verdict, Details: map[string]any{"docsCommands": forms}}
}

func installRecord(t *testing.T, dir string, verdict checks.Verdict) string {
	t.Helper()
	deferred := []map[string]string{
		{"check": "conf.destroy-guard", "page": "docs/guides/lab-reset.md", "command": seqDestroyDir},
		{"check": "conf.destroy-guard", "page": "docs/guides/lab-reset.md", "command": seqDestroyS3},
	}
	return writeRecord(t, dir, "install", checks.Result{Name: "conf.docs-commands", Suite: checks.SuiteConformance, Verdict: verdict,
		Details: map[string]any{"deferred": deferred}})
}

// The sequence of runs confirms every entry the install run deferred: each
// by a passing result of its check, in another record, that lists its form.
func TestDocsSequence(t *testing.T) {
	dir := t.TempDir()
	install := installRecord(t, dir, checks.Pass)
	dirRun := writeRecord(t, dir, "destroy-dir", scenario("conf.destroy-guard", checks.Pass, seqDestroyDir, "sha256sum -c MANIFEST.sha256"))
	s3Run := writeRecord(t, dir, "destroy-s3", scenario("conf.destroy-guard", checks.Pass, seqDestroyS3, "sha256sum -c MANIFEST.sha256"))
	h := newHarness(t)
	if code := h.run("docs-sequence", install, dirRun, s3Run); code != exitPass {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}

	if code := h.run("docs-sequence", install, dirRun); code != exitFail || !strings.Contains(h.out.String()+h.err.String(), "s3://<bucket>") {
		t.Errorf("without the S3 destroy run: exit %d\n%s%s", code, h.out.String(), h.err.String())
	}

	failedS3 := writeRecord(t, dir, "destroy-s3-failed", scenario("conf.destroy-guard", checks.Fail, seqDestroyS3))
	if code := h.run("docs-sequence", install, dirRun, failedS3); code != exitFail {
		t.Errorf("with a failed S3 destroy run: exit %d", code)
	}

	failedInstall := installRecord(t, t.TempDir(), checks.Fail)
	if code := h.run("docs-sequence", failedInstall, dirRun, s3Run); code != exitFail || !strings.Contains(h.out.String()+h.err.String(), "conf.docs-commands") {
		t.Errorf("with a failed install run: exit %d\n%s%s", code, h.out.String(), h.err.String())
	}

	if code := h.run("docs-sequence", install); code != exitRefused {
		t.Errorf("one record: exit %d, want refused", code)
	}
}

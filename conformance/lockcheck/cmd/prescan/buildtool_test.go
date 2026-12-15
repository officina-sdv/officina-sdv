// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

const (
	repoLock       = "../../../../charts/officina-sdv/components.lock.yaml"
	repoExceptions = "../../../../charts/officina-sdv/vulnerability-exceptions.yaml"
	buildToolEntry = "buildkit"
	// recordedScanDate is the day of the recorded scans below; exception
	// expiry is evaluated on that day.
	recordedScanDate = "2026-12-15"
)

// recordedBuildToolScans holds the critical findings that the lock's scanner
// (trivy 0.75.0, database of 2026-12-15) reported for each build tool image
// digest. A new build tool digest in the lock needs its scan recorded here.
var recordedBuildToolScans = map[string][]string{
	// moby/buildkit v0.34.1
	"sha256:99368f3e46177c6405b9740e4461d91cee004128daeecca78d4ceac50ec1da5c": {
		"CVE-2026-111497", "CVE-2026-123158", "CVE-2026-60002",
	},
	// moby/buildkit v0.35.2
	"sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c": {},
}

// TestLockedBuildToolHasNoUncoveredCriticalFinding runs prescan on the
// repository's lock and exceptions, with the recorded scan of the locked
// build tool image: every critical finding of that image must be covered by an
// unexpired exception for it.
func TestLockedBuildToolHasNoUncoveredCriticalFinding(t *testing.T) {
	var lock lockFile
	if err := load(repoLock, "components-lock", &lock); err != nil {
		t.Fatal(err)
	}
	digest := ""
	for _, c := range lock.Components {
		if c.Name == buildToolEntry && c.Kind == "image" {
			digest = c.Digest
		}
	}
	if digest == "" {
		t.Fatalf("the lock has no %s image entry", buildToolEntry)
	}
	ids, ok := recordedBuildToolScans[digest]
	if !ok {
		t.Fatalf("no recorded scan for the locked %s digest %s: scan it with the lock's scanner and record the critical findings", buildToolEntry, digest)
	}

	s := buildStub(t, "scanner")
	hex := strings.TrimPrefix(digest, "sha256:")
	vulns := make([][2]string, 0, len(ids))
	for _, id := range ids {
		vulns = append(vulns, [2]string{id, "CRITICAL"})
	}
	s.report(t, hex, vulns...)

	_, stdout, stderr := runPrescan(t, nil,
		"--lock", repoLock, "--exceptions", repoExceptions,
		"--scanner", s.bin, "--date", recordedScanDate, "--output", "json")
	r := decode(t, stdout)
	if len(r.Errors) != 0 {
		t.Fatalf("scan errors: %+v (stderr %s)", r.Errors, stderr)
	}
	for _, f := range r.Findings {
		if f.Image == buildToolEntry && !f.Excepted {
			t.Errorf("%s %s: critical finding %s is not covered by an exception for %s", buildToolEntry, f.Digest, f.Vulnerability, buildToolEntry)
		}
	}
}

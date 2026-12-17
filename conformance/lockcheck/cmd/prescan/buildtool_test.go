// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"slices"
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
	// moby/buildkit v0.35.2
	"sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c": {},
}

// TestRecordedScan20261215OfLockedBuildToolDigest proves that the lock and the
// vulnerability exceptions list are consistent with the scan recorded on
// 2026-12-15 for the locked build tool digest: every critical finding of that
// recorded scan is covered by an exception for the build tool. A build tool
// digest without a recorded scan fails.
//
// It is not a scan: it does not see findings published after the recorded
// date. The image scan of the locked digests is the prescan command
// (`make prescan`). When the build tool digest in the lock changes, its
// recorded entry is replaced by the scan of the new digest.
//
// The Go build image (golang) has no recorded scan in this test: its scan has
// critical findings without an exception. The image scan of the locked
// components (`make prescan`) is the only check that reports them.
func TestRecordedScan20261215OfLockedBuildToolDigest(t *testing.T) {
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

const (
	goBuildImageEntry = "golang"
	// goBuildImageScanDate is the day of the recorded scans of the Go build
	// image; exception expiry is evaluated on that day.
	goBuildImageScanDate = "2026-12-17"
)

// recordedGoBuildImageScans holds the critical findings that the lock's
// scanner (trivy 0.75.0, database of 2026-12-17) reported for each Go build
// image digest. A new Go build image digest in the lock needs its scan
// recorded here.
var recordedGoBuildImageScans = map[string][]string{
	// golang 1.27.5-alpine3.25
	"sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d": {},
}

// TestRecordedScan20261217OfLockedGoBuildImageDigest proves that the lock and
// the vulnerability exceptions list are consistent with the scan recorded on
// 2026-12-17 for the locked Go build image digest: every critical finding of
// that recorded scan is covered by an exception for the Go build image, and
// every exception naming the Go build image matches a finding of that recorded
// scan, so a stale exception fails. A Go build image digest without a recorded
// scan fails.
//
// It is not a scan: it does not see findings published after the recorded
// date. The image scan of the locked digests is the prescan command
// (`make prescan`). When the Go build image digest in the lock changes, its
// recorded entry is replaced by the scan of the new digest.
func TestRecordedScan20261217OfLockedGoBuildImageDigest(t *testing.T) {
	var lock lockFile
	if err := load(repoLock, "components-lock", &lock); err != nil {
		t.Fatal(err)
	}
	digest := ""
	for _, c := range lock.Components {
		if c.Name == goBuildImageEntry && c.Kind == "image" {
			digest = c.Digest
		}
	}
	if digest == "" {
		t.Fatalf("the lock has no %s image entry", goBuildImageEntry)
	}
	ids, recorded := recordedGoBuildImageScans[digest]
	if !recorded {
		t.Errorf("no recorded scan for the locked %s digest %s: scan it with the lock's scanner and record the critical findings", goBuildImageEntry, digest)
	}

	var exc exceptionsFile
	if err := load(repoExceptions, "vulnerability-exceptions", &exc); err != nil {
		t.Fatal(err)
	}
	for _, e := range exc.Exceptions {
		if slices.Contains(e.Components, goBuildImageEntry) && !slices.Contains(ids, e.Vulnerability) {
			t.Errorf("stale exception: %s names %s, but the recorded scan of the locked digest %s has no such finding", e.Vulnerability, goBuildImageEntry, digest)
		}
	}
	if !recorded {
		return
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
		"--scanner", s.bin, "--date", goBuildImageScanDate, "--output", "json")
	r := decode(t, stdout)
	if len(r.Errors) != 0 {
		t.Fatalf("scan errors: %+v (stderr %s)", r.Errors, stderr)
	}
	for _, f := range r.Findings {
		if f.Image == goBuildImageEntry && !f.Excepted {
			t.Errorf("%s %s: critical finding %s is not covered by an exception for %s", goBuildImageEntry, f.Digest, f.Vulnerability, goBuildImageEntry)
		}
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

// ScanStatus is the state of a Harbor scan.
type ScanStatus string

// Scan states.
const (
	ScanNone    ScanStatus = ""
	ScanPending ScanStatus = "Pending"
	ScanRunning ScanStatus = "Running"
	ScanSuccess ScanStatus = "Success"
	ScanError   ScanStatus = "Error"
)

// Vulnerability is one finding of a scan report.
type Vulnerability struct {
	ID       string
	Severity string
	Package  string
}

// ScanReport is the latest scan report of an artefact.
type ScanReport struct {
	Status          ScanStatus
	Vulnerabilities []Vulnerability
}

const (
	defaultPollInterval = 5 * time.Second
	defaultScanTimeout  = 30 * time.Minute
)

// gate waits for the scan of an artefact (triggering one after a copy, or
// when none exists) and refuses it when its latest report has a critical
// finding that no unexpired exception lists for the component.
func gate(ctx context.Context, o *Options, c lock.Component, repo, ref string, copied bool) error {
	fail := func(format string, args ...any) error {
		return &Error{Component: c.Name, Ref: ref, Reason: fmt.Sprintf(format, args...)}
	}
	report, err := o.Harbor.ScanReport(ctx, repo, c.Digest)
	if err != nil && !copied {
		return fail("scan report: %v", err)
	}
	if copied || report.Status == ScanNone || report.Status == ScanError {
		if err := o.Harbor.Scan(ctx, repo, c.Digest); err != nil {
			return fail("start the scan: %v", err)
		}
		report, err = waitScan(ctx, o, repo, c.Digest)
		if err != nil {
			return fail("%v", err)
		}
	} else if report.Status != ScanSuccess {
		if report, err = waitScan(ctx, o, repo, c.Digest); err != nil {
			return fail("%v", err)
		}
	}
	today := o.now()
	var refused []string
	for _, v := range report.Vulnerabilities {
		if !strings.EqualFold(v.Severity, "critical") {
			continue
		}
		if o.Exceptions != nil && o.Exceptions.Covers(v.ID, c.Name, today) {
			continue
		}
		refused = append(refused, v.ID+" in "+v.Package)
	}
	if len(refused) > 0 {
		sort.Strings(refused)
		return fail("critical findings outside the vulnerability exceptions: %s; the image is not promoted and not used", strings.Join(refused, ", "))
	}
	return nil
}

// waitScan polls the scan report until the scan has finished.
func waitScan(ctx context.Context, o *Options, repo, digest string) (ScanReport, error) {
	interval, timeout := o.PollInterval, o.ScanTimeout
	if interval == 0 {
		interval = defaultPollInterval
	}
	if timeout == 0 {
		timeout = defaultScanTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		r, err := o.Harbor.ScanReport(ctx, repo, digest)
		if err == nil {
			switch r.Status {
			case ScanSuccess:
				return r, nil
			case ScanError:
				return r, fmt.Errorf("the scan of %s failed", digest)
			}
		}
		select {
		case <-ctx.Done():
			return ScanReport{}, fmt.Errorf("the scan of %s did not finish in %s", digest, timeout)
		case <-time.After(interval):
		}
	}
}

// deployerImage is the lock entry name of the deployer image.
const deployerImage = "officina-bootloader"

// HarborAllowlist returns the CVE identifiers of Harbor's allowlist, rendered
// from the vulnerability exceptions: unexpired entries only, and never an
// entry whose components are all test-only deployer images of the lock,
// because a Harbor allowlist applies per CVE to every image, not per image.
func HarborAllowlist(exc *lock.VulnerabilityExceptions, l *lock.Lock, today time.Time) []string {
	testOnly := func(name string) bool {
		c, ok := l.Component(name)
		if !ok {
			// The deployer image is never mirrored into the lab, also
			// before its release is pinned in the lock.
			return name == deployerImage
		}
		return c.Stage == "deployer"
	}
	set := map[string]bool{}
	expired := map[string]bool{}
	for _, e := range exc.Expired(today) {
		expired[e.Vulnerability+"\x00"+strings.Join(e.Components, ",")] = true
	}
	for _, e := range exc.Exceptions {
		if expired[e.Vulnerability+"\x00"+strings.Join(e.Components, ",")] {
			continue
		}
		all := len(e.Components) > 0
		for _, c := range e.Components {
			all = all && testOnly(c)
		}
		if !all {
			set[e.Vulnerability] = true
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

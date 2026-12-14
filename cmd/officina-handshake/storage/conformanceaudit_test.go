// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package storage_test

import (
	"slices"
	"testing"
)

// On a test lab the conformance runner also reads the deployer's audit
// events (to count re-initialisations of the secret store), and nothing
// else of the audit bucket; it never writes there.
func TestConformanceWriterReadsDeployerAuditEvents(t *testing.T) {
	rgw := newRGW()
	run(t, config(true), rgw, &fakeStore{})
	p := rgw.roles["conformance-writer"].Policy
	if got := resourcesWith(p, "s3:GetObject"); !slices.Contains(got, arn+"officina-audit/audit/deployer/*") {
		t.Errorf("GetObject on %v; want the deployer's audit events", got)
	}
	for _, r := range resourcesWith(p, "s3:GetObject") {
		if r == arn+"officina-audit/*" || r == arn+"officina-audit/audit/*" {
			t.Errorf("GetObject on %s, wider than the deployer's events", r)
		}
	}
	if got := resourcesWith(p, "s3:ListBucket"); !slices.Contains(got, "arn:aws:s3:::officina-audit") {
		t.Errorf("ListBucket on %v; want the audit bucket", got)
	}
	for _, a := range []string{"s3:PutObject", "s3:PutObjectRetention"} {
		for _, r := range resourcesWith(p, a) {
			if r != arn+"officina-evidence/conformance/*" {
				t.Errorf("%s on %s", a, r)
			}
		}
	}
}

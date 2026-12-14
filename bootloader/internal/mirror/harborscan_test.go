// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"testing"
)

// The mirror project scans on push, so right after the copy Harbor is
// already scanning the artefact and answers the deployer's scan request
// with 409 Conflict. That is a scan in progress, not a failure: the gate
// then waits for its report.
func TestHarborClientScanAcceptsARunningScan(t *testing.T) {
	h, c := newAPIHarbor(t)
	h.scanConflict = true
	if err := c.Scan(context.Background(), "library/debian", "sha256:aa"); err != nil {
		t.Fatalf("scan while a scan runs: %v, want no error", err)
	}
	// Other refusals stay errors.
	if err := c.Scan(context.Background(), "library/other", "sha256:aa"); err == nil {
		t.Error("scan of a missing artefact: no error")
	}
}

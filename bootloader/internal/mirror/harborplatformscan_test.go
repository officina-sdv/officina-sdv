// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The gate decides on the lab platform's image of an index, so that is the
// image whose scan the deployer requests. Asking Harbor to scan the whole
// index fails (500) when the index holds attestation manifests, which its
// scanner does not support, although they are no image the lab runs.
func TestScanOfAnIndexScansTheLabPlatformsImage(t *testing.T) {
	h := newIndexHarbor()
	c := indexClient(t, h)
	if err := c.Scan(context.Background(), "openbao/openbao", indexDigest); err != nil {
		t.Fatalf("scan of an index: %v", err)
	}
	if !slices.Equal(h.scans, []string{amd64Digest}) {
		t.Errorf("scans requested for %v, want only the linux/amd64 image %s", h.scans, amd64Digest)
	}
	delete(h.children, amd64Digest)
	if err := c.Scan(context.Background(), "openbao/openbao", indexDigest); err == nil || !strings.Contains(err.Error(), "linux/amd64") {
		t.Errorf("scan of an index without linux/amd64: %v, want an error naming the platform", err)
	}
}

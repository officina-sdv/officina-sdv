// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harbor_test

import (
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// The fingerprint of the client secret the registry holds is custom
// metadata of kv/officina/sso/harbor: setting it writes no new version.
func TestAppliedMarkerIsMetadataOnly(t *testing.T) {
	const path = "kv/officina/sso/harbor"
	e := newEnv()
	e.h.hideSecret = true
	before := e.store.entries[path]
	e.run(t)
	if slices.Contains(e.store.writes, path) {
		t.Errorf("setting the marker wrote a new secret version of %s", path)
	}
	if n := countOf(e.store.metaWrites, path); n != 1 {
		t.Errorf("%d metadata writes of %s, want 1", n, path)
	}
	after := e.store.entries[path]
	if after.Data["clientSecret"] != before.Data["clientSecret"] || after.Metadata["rotatedAt"] != before.Metadata["rotatedAt"] {
		t.Errorf("the entry's value or rotatedAt changed: %v", after.Metadata)
	}
	if got, want := after.Metadata[harbor.AppliedMetadataKey], storage.Fingerprint(before.Data["clientSecret"]); got != want {
		t.Errorf("marker %q, want the SHA-256 fingerprint %q", got, want)
	}
	e.run(t)
	if n := countOf(e.store.metaWrites, path); n != 1 {
		t.Errorf("a second run wrote the marker again (%d metadata writes)", n)
	}
}

func countOf(list []string, s string) int {
	n := 0
	for _, v := range list {
		if v == s {
			n++
		}
	}
	return n
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"context"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/openbao"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// countingStore counts new secret versions and metadata-only writes.
type countingStore struct {
	fakeStore
	versions, meta map[string]int
}

func (s *countingStore) Write(ctx context.Context, path string, e storage.Secret) error {
	s.versions[path]++
	return s.fakeStore.Write(ctx, path, e)
}

func (s *countingStore) WriteMetadata(ctx context.Context, path string, md map[string]string) error {
	s.meta[path]++
	return s.fakeStore.WriteMetadata(ctx, path, md)
}

// The fingerprint of the client secret the auth method holds is custom
// metadata of kv/officina/sso/openbao: setting it writes no new version.
func TestAppliedMarkerIsMetadataOnly(t *testing.T) {
	const path = "kv/officina/sso/openbao"
	b := newBao()
	b.hideSecret = true
	st := &countingStore{fakeStore: store(), versions: map[string]int{}, meta: map[string]int{}}
	for range 2 {
		if _, err := openbao.Run(context.Background(), cfg(), b, st); err != nil {
			t.Fatal(err)
		}
	}
	if st.versions[path] != 0 {
		t.Errorf("setting the marker wrote %d new secret version(s) of %s", st.versions[path], path)
	}
	if st.meta[path] != 1 {
		t.Errorf("%d metadata writes of %s over two runs, want 1", st.meta[path], path)
	}
	e := st.fakeStore[path]
	if e.Data["clientSecret"] != "openbao-client-secret" {
		t.Error("the entry's value changed")
	}
	if got, want := e.Metadata[openbao.AppliedMetadataKey], storage.Fingerprint("openbao-client-secret"); got != want {
		t.Errorf("marker %q, want the SHA-256 fingerprint %q", got, want)
	}
}

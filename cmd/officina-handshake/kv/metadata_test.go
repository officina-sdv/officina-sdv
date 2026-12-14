// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kv_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/fakes"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/kv"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// WriteMetadata replaces the entry's custom metadata and writes no new
// secret version.
func TestKVWriteMetadataWritesNoVersion(t *testing.T) {
	bao := fakes.NewBao("officina-handshake", "jwt")
	srv := httptest.NewServer(bao)
	defer srv.Close()
	ctx := context.Background()
	c := &kv.Client{Addr: srv.URL, HTTP: srv.Client()}
	if err := c.Login(ctx, "officina-handshake", "jwt"); err != nil {
		t.Fatal(err)
	}
	const path = "kv/officina/sso/harbor"
	if err := c.Write(ctx, path, storage.Secret{Data: map[string]string{"clientSecret": "v1"},
		Metadata: map[string]string{"rotatedAt": "2026-10-31T12:00:00Z"}}); err != nil {
		t.Fatal(err)
	}
	md := map[string]string{"rotatedAt": "2026-10-31T12:00:00Z", "appliedToHarbor": storage.Fingerprint("v1")}
	if err := c.WriteMetadata(ctx, path, md); err != nil {
		t.Fatal(err)
	}
	if len(bao.Writes) != 1 {
		t.Errorf("secret versions written %v, want only the first write", bao.Writes)
	}
	got, err := c.Read(ctx, path)
	if err != nil || got.Data["clientSecret"] != "v1" || got.Metadata["appliedToHarbor"] != md["appliedToHarbor"] || got.Metadata["rotatedAt"] != md["rotatedAt"] {
		t.Errorf("read back %+v %v", got, err)
	}
	if err := c.WriteMetadata(ctx, "kv/officina/sso/missing", md); err == nil {
		t.Error("metadata of a missing entry was written")
	}
}

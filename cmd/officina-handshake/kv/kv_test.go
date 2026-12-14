// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kv_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/fakes"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/kv"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

func TestKVReadWriteWithItsMetadata(t *testing.T) {
	bao := fakes.NewBao("officina-handshake", "jwt")
	srv := httptest.NewServer(bao)
	defer srv.Close()
	ctx := context.Background()
	c := &kv.Client{Addr: srv.URL, HTTP: srv.Client()}
	if _, err := c.Read(ctx, "kv/officina/rgw/admin"); err == nil {
		t.Error("read without a login passed")
	}
	if err := c.Login(ctx, "officina-handshake", "wrong"); err == nil {
		t.Error("a wrong token logged in")
	}
	if err := c.Login(ctx, "officina-handshake", "jwt"); err != nil {
		t.Fatal(err)
	}
	if s, err := c.Read(ctx, "kv/officina/rgw/admin"); s != nil || err != nil {
		t.Errorf("missing entry: %v %v", s, err)
	}
	want := storage.Secret{Data: map[string]string{"accessKeyId": "AKID"}, Metadata: map[string]string{"rotatedAt": "2026-10-31T12:00:00Z"}}
	if err := c.Write(ctx, "kv/officina/rgw/admin", want); err != nil {
		t.Fatal(err)
	}
	if err := c.Write(ctx, "kv/officina/rgw/plain", storage.Secret{Data: map[string]string{"a": "b"}}); err != nil {
		t.Fatal(err)
	}
	got, err := c.Read(ctx, "kv/officina/rgw/admin")
	if err != nil || got.Data["accessKeyId"] != "AKID" || got.Metadata["rotatedAt"] != want.Metadata["rotatedAt"] {
		t.Errorf("read back %+v %v", got, err)
	}
	if strings.Join(bao.Writes, ",") != "kv/officina/rgw/admin,kv/officina/rgw/plain" {
		t.Errorf("writes %v", bao.Writes)
	}
	down := &kv.Client{Addr: "http://127.0.0.1:1"}
	if err := down.Login(ctx, "r", "j"); err == nil || strings.Contains(err.Error(), "j\"") {
		t.Errorf("unreachable store: %v", err)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kv_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/fakes"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/kv"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

func TestKVCreateOnlyAndDelete(t *testing.T) {
	srv := httptest.NewServer(fakes.NewBao("officina-handshake", "jwt"))
	defer srv.Close()
	ctx := context.Background()
	c := &kv.Client{Addr: srv.URL, HTTP: srv.Client()}
	if err := c.Login(ctx, "officina-handshake", "jwt"); err != nil {
		t.Fatal(err)
	}
	const p = "kv/officina/handover/first-admin"
	first := storage.Secret{Data: map[string]string{"password": "one"}, Metadata: map[string]string{"rotatedAt": "2026-11-01T00:00:00Z"}}
	if err := c.Create(ctx, p, first); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, p, storage.Secret{Data: map[string]string{"password": "two"}}); !errors.Is(err, kv.ErrExists) {
		t.Errorf("second create: %v", err)
	}
	got, err := c.Read(ctx, p)
	if err != nil || got.Data["password"] != "one" || got.Metadata["rotatedAt"] == "" {
		t.Errorf("create overwrote: %+v %v", got, err)
	}
	if err := c.Delete(ctx, p); err != nil {
		t.Fatal(err)
	}
	if s, err := c.Read(ctx, p); s != nil || err != nil {
		t.Errorf("after delete: %v %v", s, err)
	}
	if err := c.Delete(ctx, p); err != nil {
		t.Errorf("deleting a missing entry: %v", err)
	}
}

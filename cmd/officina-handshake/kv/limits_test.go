// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kv_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/fakes"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/kv"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

func loggedIn(t *testing.T) (*fakes.Bao, *kv.Client) {
	t.Helper()
	bao := fakes.NewBao("officina-handshake", "jwt")
	srv := httptest.NewServer(bao)
	t.Cleanup(srv.Close)
	c := &kv.Client{Addr: srv.URL, HTTP: srv.Client()}
	if err := c.Login(context.Background(), "officina-handshake", "jwt"); err != nil {
		t.Fatal(err)
	}
	return bao, c
}

func manyKeys(n int) map[string]string {
	md := map[string]string{}
	for i := range n {
		md[fmt.Sprintf("key%02d", i)] = "v"
	}
	return md
}

// Custom metadata beyond the secret store's limits is refused by the client
// before any request: no new version of the value is written, nothing is
// sent that the secret store would refuse, and the error names the entry,
// the key and the limit, never a value.
func TestKVRefusesCustomMetadataBeyondTheLimitsBeforeWriting(t *testing.T) {
	const path = "kv/officina/harbor/admin"
	long := strings.Repeat("s", 513)
	cases := map[string]struct {
		md   map[string]string
		want string
	}{
		"value":     {map[string]string{"handshakeSessions": long}, "handshakeSessions"},
		"key":       {map[string]string{strings.Repeat("k", 129): "v"}, "128"},
		"key count": {manyKeys(65), "64"},
	}
	for name, c := range cases {
		for _, op := range []string{"Write", "Create", "WriteMetadata"} {
			t.Run(name+"/"+op, func(t *testing.T) {
				bao, client := loggedIn(t)
				ctx := context.Background()
				var err error
				switch op {
				case "Write":
					err = client.Write(ctx, path, storage.Secret{Data: map[string]string{"password": "p"}, Metadata: c.md})
				case "Create":
					err = client.Create(ctx, path, storage.Secret{Data: map[string]string{"password": "p"}, Metadata: c.md})
				default:
					bao.Data["officina/harbor/admin"] = map[string]string{"password": "p"}
					err = client.WriteMetadata(ctx, path, c.md)
				}
				if err == nil {
					t.Fatal("metadata beyond the limits was accepted")
				}
				if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "custom metadata") {
					t.Errorf("error %q does not name the entry, %q and the custom metadata", err, c.want)
				}
				if strings.Contains(err.Error(), long) {
					t.Error("the error shows the value")
				}
				if len(bao.Writes) != 0 {
					t.Errorf("a version was written before the refusal: %v", bao.Writes)
				}
				if len(bao.Refused) != 0 {
					t.Errorf("the refused metadata reached the secret store: %v", bao.Refused)
				}
			})
		}
	}
}

// Metadata exactly at the limits is written.
func TestKVWritesCustomMetadataAtTheLimits(t *testing.T) {
	bao, client := loggedIn(t)
	md := manyKeys(62)
	md[strings.Repeat("k", 128)] = "v"
	md["handshakeSessions"] = strings.Repeat("s", 512)
	if err := client.Write(context.Background(), "kv/officina/harbor/admin", storage.Secret{Data: map[string]string{"password": "p"}, Metadata: md}); err != nil {
		t.Fatal(err)
	}
	if got := bao.Custom["officina/harbor/admin"]; len(got) != 64 || len(got["handshakeSessions"]) != 512 {
		t.Errorf("stored %d keys, sessions of %d bytes", len(got), len(got["handshakeSessions"]))
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// OpenBao accepts at most 64 custom metadata keys per entry, keys of 128
// bytes and values of 512 bytes. The client refuses anything beyond before
// it sends a request, naming the entry, the key and the limit, never a
// value; metadata at the limits is written.
func TestCustomMetadataLimits(t *testing.T) {
	keys := func(n int) map[string]string {
		md := map[string]string{}
		for i := range n {
			md[fmt.Sprintf("key%02d", i)] = "v"
		}
		return md
	}
	long := strings.Repeat("s", 513)
	atLimit := keys(62)
	atLimit[strings.Repeat("k", 128)] = "v"
	atLimit["rotatedAt"] = strings.Repeat("s", 512)
	cases := map[string]struct {
		md   map[string]string
		want string // empty: accepted
	}{
		"at the limits": {atLimit, ""},
		"value":         {map[string]string{"rotatedAt": long}, "rotatedAt"},
		"key":           {map[string]string{strings.Repeat("k", 129): "v"}, "128"},
		"key count":     {keys(65), "64"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := newFakeBao(t)
			b.addToken("bootloader-token")
			client := openbao.NewClient(b.srv.URL, b.srv.Client())
			client.SetToken("bootloader-token")
			ctx := context.Background()
			const path = "officina/harbor/internal"
			if err := client.CreateKV(ctx, path, map[string]any{"coreSecret": "canary-core-0001"}); err != nil {
				t.Fatal(err)
			}
			before := len(b.reqs())
			err := client.SetKVCustomMetadata(ctx, path, c.md)
			if c.want == "" {
				if err != nil {
					t.Fatalf("metadata at the limits: %v", err)
				}
				return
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
			for _, r := range b.reqs()[before:] {
				if r.Method == http.MethodPost {
					t.Errorf("the refused metadata was sent: %s %s", r.Method, r.Path)
				}
			}
		})
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package fakes_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/fakes"
)

// The fake secret store refuses custom metadata beyond the secret store's
// limits (64 keys, keys of 128 bytes, values of 512 bytes) with 400 and
// keeps the earlier metadata; metadata at the limits is accepted.
func TestBaoEnforcesCustomMetadataLimits(t *testing.T) {
	keys := func(n int) map[string]string {
		md := map[string]string{}
		for i := range n {
			md[fmt.Sprintf("key%02d", i)] = "v"
		}
		return md
	}
	cases := []struct {
		name string
		md   map[string]string
		want int
	}{
		{"a value of 512 bytes", map[string]string{"k": strings.Repeat("v", 512)}, http.StatusOK},
		{"a value of 513 bytes", map[string]string{"k": strings.Repeat("v", 513)}, http.StatusBadRequest},
		{"a key of 128 bytes", map[string]string{strings.Repeat("k", 128): "v"}, http.StatusOK},
		{"a key of 129 bytes", map[string]string{strings.Repeat("k", 129): "v"}, http.StatusBadRequest},
		{"64 keys", keys(64), http.StatusOK},
		{"65 keys", keys(65), http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bao := fakes.NewBao("officina-handshake", "jwt")
			before := map[string]string{"rotatedAt": "2026-11-01T12:00:00Z"}
			bao.Data["officina/x"] = map[string]string{"password": "p"}
			bao.Custom["officina/x"] = maps.Clone(before)
			srv := httptest.NewServer(bao)
			defer srv.Close()
			body, _ := json.Marshal(map[string]any{"custom_metadata": c.md})
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/kv/metadata/officina/x", bytes.NewReader(body))
			req.Header.Set("X-Vault-Token", bao.Token)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != c.want {
				t.Fatalf("status %d, want %d", resp.StatusCode, c.want)
			}
			refused := c.want == http.StatusBadRequest
			if refused != maps.Equal(bao.Custom["officina/x"], before) {
				t.Errorf("refused %v, metadata now has %d keys", refused, len(bao.Custom["officina/x"]))
			}
			if refused != (len(bao.Refused) == 1) {
				t.Errorf("refused writes recorded: %v", bao.Refused)
			}
		})
	}
}

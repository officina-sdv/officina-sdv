// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package fakes

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
)

// Bao is an in-memory secret store: Kubernetes auth for one role and token,
// and a KV version 2 engine at kv/ that enforces the secret store's limits
// on custom metadata.
type Bao struct {
	Role, JWT, Token string

	mu     sync.Mutex
	Data   map[string]map[string]string
	Custom map[string]map[string]string
	// Writes records every KV write path.
	Writes []string
	// Refused records every custom metadata write beyond the limits.
	Refused []string
	// Denied counts requests without the token.
	Denied int
}

// NewBao returns an empty secret store that accepts jwt for role.
func NewBao(role, jwt string) *Bao {
	return &Bao{Role: role, JWT: jwt, Token: "fake-token", Data: map[string]map[string]string{}, Custom: map[string]map[string]string{}}
}

// ServeHTTP implements http.Handler.
func (b *Bao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	if p == "auth/kubernetes/login" {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["role"] != b.Role || in["jwt"] != b.JWT {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": b.Token}})
		return
	}
	if r.Header.Get("X-Vault-Token") != b.Token {
		b.Denied++
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch {
	case strings.HasPrefix(p, "kv/data/"):
		key := strings.TrimPrefix(p, "kv/data/")
		if r.Method == http.MethodGet {
			d, ok := b.Data[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": d}})
			return
		}
		var in struct {
			Options *struct {
				CAS *int `json:"cas"`
			} `json:"options"`
			Data map[string]string `json:"data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if _, exists := b.Data[key]; exists && in.Options != nil && in.Options.CAS != nil && *in.Options.CAS == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b.Data[key] = in.Data
		b.Writes = append(b.Writes, "kv/"+key)
	case strings.HasPrefix(p, "kv/metadata/"):
		key := strings.TrimPrefix(p, "kv/metadata/")
		if r.Method == http.MethodGet {
			if _, ok := b.Data[key]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"custom_metadata": b.Custom[key]}})
			return
		}
		if r.Method == http.MethodDelete {
			if _, ok := b.Data[key]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(b.Data, key)
			delete(b.Custom, key)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var in struct {
			Custom map[string]string `json:"custom_metadata"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if !customMetadataAccepted(in.Custom) {
			b.Refused = append(b.Refused, "kv/"+key)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b.Custom[key] = in.Custom
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// The secret store's limits on an entry's custom metadata; a write beyond
// them is refused with 400 Bad Request and changes nothing.
const (
	customMetadataKeys        = 64
	customMetadataKeyLength   = 128
	customMetadataValueLength = 512
)

func customMetadataAccepted(md map[string]string) bool {
	if len(md) > customMetadataKeys {
		return false
	}
	for k, v := range md {
		if len(k) > customMetadataKeyLength || len(v) > customMetadataValueLength {
			return false
		}
	}
	return true
}

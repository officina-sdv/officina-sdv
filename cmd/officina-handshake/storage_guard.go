// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/officina-sdv/officina-sdv/internal/cephreadiness"
)

// Each potentially mutating HTTP request gets a new observation. A successful
// earlier hook or request is not a lease for the remainder of the storage job.
type storageGuardTransport struct {
	next  http.RoundTripper
	guard func(context.Context) error
}

func (t storageGuardTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		if err := t.guard(r.Context()); err != nil {
			return nil, errors.New("storage mutation refused by fresh readiness guard")
		}
	}
	return t.next.RoundTrip(r)
}
func storageReadinessGuard(f storageFlags) (func(context.Context) error, error) {
	data, err := cephreadiness.ReadFileBounded(f.readinessConfig, cephreadiness.MaxReceiptBytes)
	if err != nil {
		return nil, err
	}
	cfg, err := cephreadiness.DecodeConfig(data)
	if err != nil {
		return nil, err
	}
	hc, err := httpClient(f.issuerCA)
	if err != nil {
		return nil, err
	}
	api := &cephreadiness.HTTPAPI{BaseURL: f.apiServer, Client: hc, TokenFile: f.tokenFile}
	return func(ctx context.Context) error { _, err := cephreadiness.Guard(ctx, api, cfg, time.Now); return err }, nil
}
func guardStorageClient(hc *http.Client, guard func(context.Context) error) {
	next := hc.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	hc.Transport = storageGuardTransport{next: next, guard: guard}
}

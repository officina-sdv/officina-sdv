// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

type guardRecordingTransport struct{ calls int }

func (r *guardRecordingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls++
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}
func TestStorageGuardChecksEachMutation(t *testing.T) {
	next := &guardRecordingTransport{}
	checks := 0
	tr := storageGuardTransport{next: next, guard: func(context.Context) error {
		checks++
		if checks > 1 {
			return errors.New("expired")
		}
		return nil
	}}
	for _, method := range []string{"GET", "PUT", "POST", "DELETE"} {
		req, _ := http.NewRequestWithContext(context.Background(), method, "https://example.invalid", nil)
		resp, err := tr.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if (method == "POST" || method == "DELETE") != (err != nil) {
			t.Fatalf("%s: %v", method, err)
		}
	}
	if checks != 3 || next.calls != 2 {
		t.Fatalf("checks=%d writes=%d", checks, next.calls)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// flakyTransport fails the first drops requests without a response, the way
// a connection that Harbor closed while it was reused fails (EOF), and
// counts the requests per method.
type flakyTransport struct {
	mu    sync.Mutex
	drops int
	calls map[string]int
}

func (f *flakyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls[r.Method]++
	drop := f.drops > 0
	if drop {
		f.drops--
	}
	f.mu.Unlock()
	if drop {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, io.EOF
	}
	return http.DefaultTransport.RoundTrip(r)
}

func flakyHarbor(t *testing.T, drops int, status int) (mirror.HarborClient, *flakyTransport, *[]string) {
	t.Helper()
	var bodies []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.Method+" "+string(b))
		mu.Unlock()
		w.WriteHeader(status)
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"name":"robot$x","secret":"s"}`))
		}
	}))
	t.Cleanup(srv.Close)
	tr := &flakyTransport{drops: drops, calls: map[string]int{}}
	return mirror.HarborClient{URL: srv.URL, HTTP: &http.Client{Transport: tr}, RetryWait: time.Millisecond}, tr, &bodies
}

// An idempotent call (here the PUT of the CVE allowlist) that fails without
// a response is sent again, with the same body, up to three times in all.
func TestHarborRetriesIdempotentCallsWithoutResponse(t *testing.T) {
	h, tr, bodies := flakyHarbor(t, 2, http.StatusOK)
	if err := h.SetCVEAllowlist(context.Background(), []string{"CVE-2026-1"}); err != nil {
		t.Fatalf("two dropped connections, then success: %v", err)
	}
	if tr.calls[http.MethodPut] != 3 {
		t.Errorf("PUT sent %d times, want 3", tr.calls[http.MethodPut])
	}
	if len(*bodies) != 1 || !strings.Contains((*bodies)[0], "CVE-2026-1") {
		t.Errorf("Harbor received %q, want the allowlist once", *bodies)
	}

	h, tr, _ = flakyHarbor(t, 3, http.StatusOK)
	err := h.SetCVEAllowlist(context.Background(), []string{"CVE-2026-1"})
	if err == nil || !errors.Is(err, io.EOF) || !strings.Contains(err.Error(), "PUT system/CVEAllowlist") {
		t.Fatalf("three dropped connections: %v, want the EOF of PUT system/CVEAllowlist", err)
	}
	if tr.calls[http.MethodPut] != 3 {
		t.Errorf("PUT sent %d times, want 3", tr.calls[http.MethodPut])
	}
}

// A POST is not idempotent (it creates a robot account or starts a scan): it
// is never sent again. A response with an error status is not retried
// either.
func TestHarborDoesNotRetryPostOrStatusErrors(t *testing.T) {
	h, tr, _ := flakyHarbor(t, 1, http.StatusCreated)
	if _, err := h.CreateRobot(context.Background(), "officina-mirror", time.Hour); err == nil {
		t.Fatal("dropped POST succeeded")
	}
	if tr.calls[http.MethodPost] != 1 {
		t.Errorf("POST sent %d times, want 1", tr.calls[http.MethodPost])
	}

	h, tr, _ = flakyHarbor(t, 0, http.StatusInternalServerError)
	if err := h.SetCVEAllowlist(context.Background(), nil); err == nil {
		t.Fatal("500 accepted")
	}
	if tr.calls[http.MethodPut] != 1 {
		t.Errorf("PUT with a 500 response sent %d times, want 1", tr.calls[http.MethodPut])
	}
}

// A cancelled context stops the retries.
func TestHarborRetryStopsWithTheContext(t *testing.T) {
	h, tr, _ := flakyHarbor(t, 3, http.StatusOK)
	h.RetryWait = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := h.SetCVEAllowlist(ctx, nil); err == nil {
		t.Fatal("cancelled retry succeeded")
	}
	if time.Since(start) > 5*time.Second || tr.calls[http.MethodPut] != 1 {
		t.Errorf("retry did not stop with the context: %d calls in %s", tr.calls[http.MethodPut], time.Since(start))
	}
}

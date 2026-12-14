// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// refusingHarbor accepts admin only with one password and records what it
// was sent.
type refusingHarbor struct {
	mu       sync.Mutex
	accepted string
	requests []string
}

func (h *refusingHarbor) client(t *testing.T) (mirror.HarborClient, *string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		_, pw, _ := r.BasicAuth()
		h.requests = append(h.requests, r.Method+" "+pw)
		if pw != h.accepted {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"name":"robot$x","secret":"s","expires_at":1}`))
	}))
	t.Cleanup(srv.Close)
	current := "stale"
	return mirror.HarborClient{URL: srv.URL, HTTP: srv.Client(), RetryWait: time.Millisecond,
		Credentials: func(context.Context) (string, string, error) { return "admin", current, nil }}, &current
}

// On a 401 the client asks once what to do, and sends the call once more
// with the credentials of that moment, whatever its method.
func TestHarborClientAsksOnceWhenRefused(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(mirror.HarborClient) error{
		"PUT":  func(c mirror.HarborClient) error { return c.SetCVEAllowlist(ctx, nil) },
		"POST": func(c mirror.HarborClient) error { _, err := c.CreateRobot(ctx, "p", time.Hour); return err },
	}
	for method, call := range calls {
		t.Run(method+" is sent again with the new password", func(t *testing.T) {
			h := &refusingHarbor{accepted: "fresh"}
			c, current := h.client(t)
			asked := []string{}
			c.Unauthorized = func(_ context.Context, pw string) (bool, error) {
				asked = append(asked, pw)
				*current = "fresh"
				return true, nil
			}
			if err := call(c); err != nil {
				t.Fatal(err)
			}
			if len(asked) != 1 || asked[0] != "stale" {
				t.Errorf("asked %v, want once with the refused password", asked)
			}
			if want := []string{method + " stale", method + " fresh"}; strings.Join(h.requests, ",") != strings.Join(want, ",") {
				t.Errorf("requests %v, want %v", h.requests, want)
			}
		})
	}
	t.Run("a second refusal of the same call is not asked about", func(t *testing.T) {
		h := &refusingHarbor{accepted: "fresh"}
		c, _ := h.client(t)
		asked := 0
		// The answer gives up at last, so that a client that keeps asking
		// ends and is seen.
		c.Unauthorized = func(context.Context, string) (bool, error) {
			asked++
			return asked < 5, nil
		}
		err := c.SetCVEAllowlist(ctx, nil)
		if err == nil || !strings.Contains(err.Error(), "401") {
			t.Fatalf("error %v, want the 401", err)
		}
		if asked != 1 || len(h.requests) != 2 {
			t.Errorf("asked %d times, %d requests; want one question and one repeat", asked, len(h.requests))
		}
	})
	t.Run("told not to send again", func(t *testing.T) {
		h := &refusingHarbor{accepted: "fresh"}
		c, _ := h.client(t)
		c.Unauthorized = func(context.Context, string) (bool, error) { return false, nil }
		if err := c.SetCVEAllowlist(ctx, nil); err == nil || !strings.Contains(err.Error(), "harbor PUT system/CVEAllowlist: 401") {
			t.Fatalf("error %v", err)
		}
		if len(h.requests) != 1 {
			t.Errorf("%d requests", len(h.requests))
		}
	})
	t.Run("the answer's error ends the call", func(t *testing.T) {
		h := &refusingHarbor{accepted: "fresh"}
		c, _ := h.client(t)
		stop := errors.New("no other password")
		c.Unauthorized = func(context.Context, string) (bool, error) { return true, stop }
		if err := c.SetCVEAllowlist(ctx, nil); !errors.Is(err, stop) {
			t.Fatalf("error %v", err)
		}
		if len(h.requests) != 1 {
			t.Errorf("%d requests", len(h.requests))
		}
	})
	t.Run("an accepted call is not asked about", func(t *testing.T) {
		h := &refusingHarbor{accepted: "stale"}
		c, _ := h.client(t)
		c.Unauthorized = func(context.Context, string) (bool, error) {
			t.Error("asked about an accepted call")
			return false, nil
		}
		if err := c.SetCVEAllowlist(ctx, nil); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("the check of a password never asks", func(t *testing.T) {
		h := &refusingHarbor{accepted: "fresh"}
		c, _ := h.client(t)
		c.Unauthorized = func(context.Context, string) (bool, error) {
			t.Error("the check of a password asked what to do about its refusal")
			return true, nil
		}
		if ok, err := c.Accepts(ctx, "admin", "stale"); ok || err != nil {
			t.Errorf("accepts %t %v", ok, err)
		}
		if ok, err := c.Accepts(ctx, "admin", "fresh"); !ok || err != nil {
			t.Errorf("accepts %t %v", ok, err)
		}
	})
}

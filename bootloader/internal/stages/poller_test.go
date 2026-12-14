// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// A wait that times out names the last state it saw, not the attempt its own
// deadline cut short: the operator needs the 401, not "deadline exceeded".
func TestPollerReportsTheLastCompletedAttempt(t *testing.T) {
	for name, cut := range map[string]func(ctx context.Context) (bool, string, error){
		"the cut attempt returns an error": func(ctx context.Context) (bool, string, error) {
			<-ctx.Done()
			return false, "", fmt.Errorf("request: %w", ctx.Err())
		},
		"the cut attempt returns a state": func(ctx context.Context) (bool, string, error) {
			<-ctx.Done()
			return false, "request: " + ctx.Err().Error(), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			p := stages.Poller{Timeout: 30 * time.Millisecond, Interval: time.Millisecond}
			err := p.Wait(context.Background(), "the registry", func(ctx context.Context) (bool, string, error) {
				if calls++; calls == 1 {
					return false, "401 Unauthorized", nil
				}
				return cut(ctx)
			})
			if err == nil || !strings.Contains(err.Error(), "401 Unauthorized") || strings.Contains(err.Error(), "deadline") {
				t.Errorf("error %v, want the last completed attempt (401 Unauthorized)", err)
			}
			if calls != 2 {
				t.Errorf("%d attempts", calls)
			}
		})
	}
}

// Without any completed attempt the cut one is all there is to report.
func TestPollerReportsACutAttemptWhenNoneCompleted(t *testing.T) {
	p := stages.Poller{Timeout: 20 * time.Millisecond, Interval: time.Millisecond}
	err := p.Wait(context.Background(), "the registry", func(ctx context.Context) (bool, string, error) {
		<-ctx.Done()
		return false, "", fmt.Errorf("request: %w", ctx.Err())
	})
	if err == nil || !strings.Contains(err.Error(), "the registry: timed out: request:") {
		t.Errorf("error %v", err)
	}
}

// An attempt that succeeds as the deadline passes still counts.
func TestPollerAcceptsASuccessAtTheDeadline(t *testing.T) {
	p := stages.Poller{Timeout: 20 * time.Millisecond, Interval: time.Millisecond}
	err := p.Wait(context.Background(), "the registry", func(ctx context.Context) (bool, string, error) {
		<-ctx.Done()
		return true, "", nil
	})
	if err != nil {
		t.Errorf("error %v", err)
	}
}

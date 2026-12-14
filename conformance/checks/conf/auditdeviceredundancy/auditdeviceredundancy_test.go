// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package auditdeviceredundancy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

var fast = Timing{Outage: 20 * time.Millisecond, Interval: 5 * time.Millisecond, Arrival: 10 * time.Millisecond, Poll: time.Millisecond}

type simLab struct {
	stopped     bool
	restored    bool
	requests    []string
	failWhile   bool // a store that stops serving without the collector
	dropsFile   bool
	neverArrive bool
}

func (l *simLab) StopCollector(context.Context) (func() error, error) {
	l.stopped = true
	return func() error { l.stopped = false; l.restored = true; return nil }, nil
}
func (l *simLab) SecretRequest(_ context.Context, path string) error {
	if l.failWhile && l.stopped {
		return errors.New("503 audit device unavailable")
	}
	l.requests = append(l.requests, path)
	return nil
}
func (l *simLab) found(paths []string, drop bool) map[string]bool {
	m := map[string]bool{}
	for i, p := range paths {
		m[p] = !drop || i != 0
	}
	return m
}
func (l *simLab) FileStream(_ context.Context, paths []string) (map[string]bool, error) {
	return l.found(paths, l.dropsFile), nil
}
func (l *simLab) Bucket(_ context.Context, paths []string) (map[string]bool, error) {
	return l.found(paths, l.neverArrive), nil
}

func TestRedundantAuditPasses(t *testing.T) {
	l := &simLab{}
	rep, err := Evaluate(context.Background(), l, "01M6", fast)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	if !l.restored || len(l.requests) == 0 || !strings.HasPrefix(l.requests[0], "officina/smoke/audit-redundancy-01m6-") {
		t.Errorf("restored %t, requests %v", l.restored, l.requests)
	}
}

func TestRedundancyFailures(t *testing.T) {
	for name, c := range map[string]struct {
		l    *simLab
		want string
	}{
		"store stops serving": {&simLab{failWhile: true}, "failed during the collector outage"},
		"file stream gap":     {&simLab{dropsFile: true}, "missing from the file audit stream"},
		"never arrives":       {&simLab{neverArrive: true}, "did not reach audit/secret-store-file/"},
	} {
		rep, err := Evaluate(context.Background(), c.l, "01M6", fast)
		if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
			t.Errorf("%s: verdict %s, err %v, %v", name, rep.Verdict, err, rep.Observations)
		}
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

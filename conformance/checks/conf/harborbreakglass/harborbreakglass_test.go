// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harborbreakglass

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// fakeRegistry issues passwords that work once, as the lab must.
type fakeRegistry struct {
	issued    []string
	used      map[string]bool
	trace     Trace
	traceDown Trace
	down      bool
	ui        bool
	stopped   int
	restored  int
	clock     time.Time
	issueErr  error
}

func newFake() *fakeRegistry {
	return &fakeRegistry{used: map[string]bool{}, trace: Trace{true, true, true}, traceDown: Trace{true, true, true}, ui: true,
		clock: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)}
}

func (f *fakeRegistry) Issue(context.Context) (string, error) {
	if f.issueErr != nil {
		return "", f.issueErr
	}
	pw := fmt.Sprintf("issued-%d", len(f.issued))
	f.issued = append(f.issued, pw)
	return pw, nil
}

func (f *fakeRegistry) login(pw string) bool {
	if f.used[pw] || pw != f.issued[len(f.issued)-1] {
		return false
	}
	f.used[pw] = true
	return true
}

func (f *fakeRegistry) LoginInside(_ context.Context, pw string) (bool, error) {
	return f.login(pw), nil
}
func (f *fakeRegistry) LoginDocumented(_ context.Context, pw string) (bool, error) {
	return f.login(pw), nil
}
func (f *fakeRegistry) UIRefusedOutside(context.Context) (bool, error) { return f.ui, nil }
func (f *fakeRegistry) TraceSince(context.Context, time.Time) (Trace, error) {
	if f.down {
		return f.traceDown, nil
	}
	return f.trace, nil
}
func (f *fakeRegistry) StopCollector(context.Context) (func() error, error) {
	f.stopped++
	f.down = true
	return func() error { f.restored++; return nil }, nil
}
func (f *fakeRegistry) Now() time.Time { f.clock = f.clock.Add(time.Second); return f.clock }

func observed(rep checks.Report, s string) bool {
	for _, o := range rep.Observations {
		if strings.Contains(o, s) {
			return true
		}
	}
	return false
}

func TestEveryLoginTracedPasses(t *testing.T) {
	f := newFake()
	rep, err := Evaluate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if len(f.issued) != 3 || f.stopped != 1 || f.restored != 1 {
		t.Errorf("issued %d, collector stopped %d restored %d", len(f.issued), f.stopped, f.restored)
	}
	logins, _ := rep.Details["logins"].([]Login)
	if len(logins) != 3 || logins[0].Path != PathInside || logins[1].Path != PathDocumented || logins[2].Path != PathCollectorDn {
		t.Errorf("logins %+v", logins)
	}
}

func TestFailures(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(f *fakeRegistry)
		want    string
	}{
		"no alert":       {func(f *fakeRegistry) { f.trace.Alert = false }, "alert false"},
		"no rotation":    {func(f *fakeRegistry) { f.trace.Rotated = false }, "rotation false"},
		"UI reachable":   {func(f *fakeRegistry) { f.ui = false }, "sign-in UI"},
		"lost in outage": {func(f *fakeRegistry) { f.traceDown.Alert = false }, "collector outage"},
	} {
		f := newFake()
		c.breakIt(f)
		rep, err := Evaluate(context.Background(), f)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Verdict != checks.Fail || !observed(rep, c.want) {
			t.Errorf("%s: verdict %s, %v; want fail with %q", name, rep.Verdict, rep.Observations, c.want)
		}
	}
}

// staleRegistry accepts every password it ever issued.
type staleRegistry struct{ *fakeRegistry }

func (s staleRegistry) LoginDocumented(_ context.Context, pw string) (bool, error) {
	for _, i := range s.issued {
		if i == pw {
			return true, nil
		}
	}
	return false, nil
}

func TestEarlierPasswordAcceptedFails(t *testing.T) {
	rep, err := Evaluate(context.Background(), staleRegistry{newFake()})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observed(rep, "earlier issued password") {
		t.Errorf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

func TestLabWithoutBreakGlassFails(t *testing.T) {
	rep, err := Evaluate(context.Background(), &LabSource{})
	if err != nil || rep.Verdict != checks.Fail || !observed(rep, "break-glass harbor") {
		t.Errorf("verdict %s, %v, %v", rep.Verdict, rep.Observations, err)
	}
}

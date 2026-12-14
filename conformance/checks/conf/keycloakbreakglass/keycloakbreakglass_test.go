// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package keycloakbreakglass

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// fakeKeycloak behaves as the contract asks unless a test breaks it.
type fakeKeycloak struct {
	current       string
	used          map[string]bool
	clientEnabled bool
	lastIssue     IssueTrace
	login         LoginTrace
	loginDown     LoginTrace
	down          bool
	acked         bool
	reuse         bool
	acceptAlways  bool
	clock         time.Time
	n             int
}

func newFake() *fakeKeycloak {
	return &fakeKeycloak{used: map[string]bool{}, clientEnabled: true, login: LoginTrace{true, true, true, true},
		loginDown: LoginTrace{true, true, true, true}, acked: true, clock: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)}
}

func (f *fakeKeycloak) Issue(_ context.Context, u *Unverified) (IssueResult, error) {
	if u != nil && f.clientEnabled && !f.acceptAlways {
		f.lastIssue = IssueTrace{Event: true, Source: "deployer", Result: "denied", Verified: false, Reason: u.Reason}
		return IssueResult{ExitCode: 9}, nil
	}
	f.n++
	f.current = fmt.Sprintf("issued-%d", f.n)
	if u != nil {
		f.lastIssue = IssueTrace{Event: true, Source: "deployer", Result: "success", Verified: false, Reason: u.Reason, UnverifiedAlert: true}
	} else {
		f.lastIssue = IssueTrace{Event: true, Source: "deployer", Result: "success", Verified: true}
	}
	return IssueResult{Password: f.current}, nil
}

func (f *fakeKeycloak) Login(_ context.Context, pw string) (bool, error) {
	if pw != f.current || (f.used[pw] && !f.reuse) {
		return false, nil
	}
	f.used[pw] = true
	return true, nil
}

func (f *fakeKeycloak) SetClientEnabled(_ context.Context, on bool) error {
	f.clientEnabled = on
	return nil
}
func (f *fakeKeycloak) IssueTrace(context.Context, time.Time) (IssueTrace, error) {
	return f.lastIssue, nil
}
func (f *fakeKeycloak) LoginTrace(context.Context, time.Time) (LoginTrace, error) {
	if f.down {
		return f.loginDown, nil
	}
	return f.login, nil
}
func (f *fakeKeycloak) AckUnverifiedAlerts(context.Context) (bool, error) { return f.acked, nil }
func (f *fakeKeycloak) StopCollector(context.Context) (func() error, error) {
	f.down = true
	return func() error { return nil }, nil
}
func (f *fakeKeycloak) Now() time.Time { f.clock = f.clock.Add(time.Second); return f.clock }

func observed(rep checks.Report, s string) bool {
	for _, o := range rep.Observations {
		if strings.Contains(o, s) {
			return true
		}
	}
	return false
}

func TestContractHoldsPasses(t *testing.T) {
	f := newFake()
	rep, err := Evaluate(context.Background(), f, "01M6RUN")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if !f.clientEnabled {
		t.Error("the officina-bootloader client was left disabled")
	}
}

func TestFailures(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(f *fakeKeycloak)
		want    string
	}{
		"reusable value":      {func(f *fakeKeycloak) { f.reuse = true }, "issued value accepted again true"},
		"no rotation":         {func(f *fakeKeycloak) { f.login.Rotated = false }, "rotation false"},
		"not flagged":         {func(f *fakeKeycloak) { f.login.BreakGlass = false }, "flagged break-glass false"},
		"unverified accepted": {func(f *fakeKeycloak) { f.acceptAlways = true }, "with the client enabled"},
		"alerts left open":    {func(f *fakeKeycloak) { f.acked = false }, "were not closed"},
		"lost in outage":      {func(f *fakeKeycloak) { f.loginDown.Alert = false }, "collector outage"},
	} {
		f := newFake()
		c.breakIt(f)
		rep, err := Evaluate(context.Background(), f, "01M6RUN")
		if err != nil {
			t.Fatal(err)
		}
		if rep.Verdict != checks.Fail || !observed(rep, c.want) {
			t.Errorf("%s: verdict %s, %v; want fail with %q", name, rep.Verdict, rep.Observations, c.want)
		}
	}
}

func TestLabWithoutBreakGlassFails(t *testing.T) {
	rep, err := Evaluate(context.Background(), &LabSource{}, "01M6RUN")
	if err != nil || rep.Verdict != checks.Fail || !observed(rep, "break-glass keycloak") {
		t.Errorf("verdict %s, %v, %v", rep.Verdict, rep.Observations, err)
	}
}

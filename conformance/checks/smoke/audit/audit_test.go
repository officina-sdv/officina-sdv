// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

var t0 = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// fakeSource is a lab where every part works unless changed.
type fakeSource struct {
	noIdentity bool
	missing    map[string]bool // source -> event never arrives
	late       bool
	unverified Unverified
	streams    [2]bool
	bg         BreakGlass
	alerts     int
	canary     bool
	worm       Worm
	free       float64
	verified   bool
	// caused are the kinds caused ("source action"); attacked is the key
	// the WORM attack targeted.
	caused   []string
	attacked string
}

func good() *fakeSource {
	return &fakeSource{
		missing:    map[string]bool{},
		unverified: Unverified{ExitCode: 9, AuditEventFound: true, BeforeAnyRequest: true},
		streams:    [2]bool{true, true},
		bg:         BreakGlass{EventFlagged: true, AlertRaised: true, Rotated: true, StaleRefused: true},
		worm:       Worm{RightsProof: true, DeleteRefused: true, OverwriteRefused: true, RefusedByLock: true, MarkerRemoved: true},
		free:       64,
		verified:   true,
	}
}

func (f *fakeSource) Cause(_ context.Context, k Kind) error {
	f.caused = append(f.caused, k.Source+" "+k.Action)
	if f.noIdentity && k.Source == SourceIdentityProvider {
		return needs("the identity provider")
	}
	return nil
}

func (f *fakeSource) Find(_ context.Context, k Kind, since time.Time) (Found, error) {
	if f.missing[k.Source] {
		return Found{}, nil
	}
	lat := 30 * time.Second
	if f.late {
		lat = 6 * time.Minute
	}
	return Found{Found: true, Latency: lat, Who: "smoke", What: k.Action, When: since, Result: "success", Verified: f.verified, Key: "audit/" + k.Source + "/2026/11/01/01M6.ndjson"}, nil
}

func (f *fakeSource) SecretStoreStreams(context.Context) (bool, bool, error) {
	if f.noIdentity {
		return false, false, needs("the secret-store smoke role")
	}
	return f.streams[0], f.streams[1], nil
}

func (f *fakeSource) BreakGlass(_ context.Context, acct string) (BreakGlass, error) {
	if f.noIdentity {
		return BreakGlass{}, needs("break-glass")
	}
	bg := f.bg
	bg.Account = acct
	return bg, nil
}

func (f *fakeSource) UnverifiedAttempt(context.Context) (Unverified, error) {
	if f.noIdentity {
		return Unverified{}, needs("device authorization")
	}
	return f.unverified, nil
}

func (f *fakeSource) AckSmokeAlert(context.Context) (int, error) {
	if f.noIdentity {
		return 0, needs("alerts")
	}
	return f.alerts, nil
}

func (f *fakeSource) CanaryFound(context.Context) (bool, error) { return f.canary, nil }
func (f *fakeSource) AttackEvent(_ context.Context, key string) (Worm, error) {
	f.attacked = key
	return f.worm, nil
}
func (f *fakeSource) AuditVolumeFreePercent(context.Context) (float64, error) { return f.free, nil }
func (f *fakeSource) Now() time.Time                                          { return t0 }

func evaluate(t *testing.T, f *fakeSource) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), f, "01M6RUN")
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestEveryEventFoundPasses(t *testing.T) {
	rep := evaluate(t, good())
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if k := rep.Details["kinds"].([]KindResult); len(k) != 5 || !k[0].Found {
		t.Errorf("kinds = %+v", k)
	}
}

func TestIdentityPartsStayRedWithoutIdentityProvider(t *testing.T) {
	f := good()
	f.noIdentity = true
	f.verified = false
	rep := evaluate(t, f)
	if rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s, want fail", rep.Verdict)
	}
	obs := strings.Join(rep.Observations, "\n")
	for _, want := range []string{"identity-provider LOGIN", "break-glass keycloak/break-glass", "break-glass harbor/admin", "unverified-identity refusal", "secret-store streams"} {
		if !strings.Contains(obs, want) {
			t.Errorf("observations do not mention %q: %v", want, rep.Observations)
		}
	}
	if strings.Contains(obs, "not verified") {
		t.Error("an unverified deployer event was required verified before the identity step exists")
	}
}

func TestAuditFailures(t *testing.T) {
	cases := map[string]struct {
		change func(*fakeSource)
		want   string
	}{
		"gitops event missing":     {func(f *fakeSource) { f.missing[SourceGitOps] = true }, "no gitops gitops.sync event"},
		"late events":              {func(f *fakeSource) { f.late = true }, "took 6m0s"},
		"one stream":               {func(f *fakeSource) { f.streams[1] = false }, "not in both streams"},
		"break-glass not rotated":  {func(f *fakeSource) { f.bg.Rotated = false }, "rotated false"},
		"unverified accepted":      {func(f *fakeSource) { f.unverified.ExitCode = 0 }, "exit 0 (want 9)"},
		"unverified alerted":       {func(f *fakeSource) { f.unverified.AlertRaised = true }, "alert raised true"},
		"open alerts":              {func(f *fakeSource) { f.alerts = 2 }, "2 open alerts"},
		"deployer not verified":    {func(f *fakeSource) { f.verified = false }, "not verified"},
		"canary leaked":            {func(f *fakeSource) { f.canary = true }, "canary"},
		"event deleted":            {func(f *fakeSource) { f.worm.DeleteRefused = false }, "delete refused false"},
		"audit volume nearly full": {func(f *fakeSource) { f.free = 15 }, "15.0% free"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := good()
			c.change(f)
			rep := evaluate(t, f)
			if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, observations %v, want %q", rep.Verdict, rep.Observations, c.want)
			}
		})
	}
}

func TestFailedRightsProofIsAnError(t *testing.T) {
	f := good()
	f.worm.RightsProof = false
	if _, err := Evaluate(context.Background(), f, "01M6RUN"); err == nil {
		t.Error("a failed rights proof did not make the check an error")
	}
}

func TestParseBatchAndMatch(t *testing.T) {
	data := []byte(`{"time":"2026-11-01T12:00:05Z","source":"gitops","who":{"username":"officina-smoke"},"what":{"action":"gitops.sync","target":"argocd/officina-smoke"},"result":"success"}
not json
{"time":"2026-11-01T11:00:00Z","source":"gitops","what":{"action":"gitops.sync","target":"argocd/officina-smoke"}}
`)
	evs := ParseBatch(data)
	if len(evs) != 2 {
		t.Fatalf("events = %+v", evs)
	}
	k := Kind{SourceGitOps, "gitops.sync", "officina-smoke"}
	if !evs[0].Matches(k, t0) || evs[1].Matches(k, t0) {
		t.Error("Matches does not apply source, action, target and time")
	}
}

func TestParseDFFree(t *testing.T) {
	out := []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sdb 10255636 2051127 8204509 21% /openbao/audit\n")
	if f, err := ParseDFFree(out); err != nil || f != 79 {
		t.Errorf("free %v, err %v", f, err)
	}
	if _, err := ParseDFFree([]byte("x")); err == nil {
		t.Error("invalid df output accepted")
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

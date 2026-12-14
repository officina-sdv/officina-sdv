// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package secretrotation

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

var t0 = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// fakeLab rotates every secret on a scope-all run unless a test breaks it.
type fakeLab struct {
	snap      map[string]Snapshot
	submitted []string
	skip      string
	probes    Probes
	both      map[string]bool
	sso       map[string]bool
	creds     Credentials
	plan      int
	age       checks.Verdict
	leak      bool
	dueChange int
}

var names = []string{"sso-harbor", "rgw-admin", "keycloak-db", "harbor-internal"}

func newLab() *fakeLab {
	f := &fakeLab{snap: map[string]Snapshot{}, both: map[string]bool{"harbor": true, "openbao": true, "argo-workflows": true},
		sso:   map[string]bool{"argocd": true, "argo-workflows": true, "harbor": true, "openbao": true},
		creds: Credentials{RGWKeys: map[string]int{"officina-rgw-admin": 1, "officina-audit-collector": 1}, DatabaseRoles: 1},
		age:   checks.Pass, probes: Probes{SSOFailures: map[string]int{}}}
	for _, n := range names {
		f.snap[n] = Snapshot{Version: 1, RotatedAt: t0.AddDate(0, 0, -5)}
	}
	return f
}

func (f *fakeLab) Rotatable(context.Context) ([]string, error) { return names, nil }
func (f *fakeLab) Snapshot(context.Context) (map[string]Snapshot, error) {
	out := map[string]Snapshot{}
	for k, v := range f.snap {
		out[k] = v
	}
	return out, nil
}
func (f *fakeLab) StartProbes(context.Context) (func() (Probes, error), error) {
	return func() (Probes, error) { return f.probes, nil }, nil
}
func (f *fakeLab) Submit(_ context.Context, scope string) (Workflow, error) {
	f.submitted = append(f.submitted, scope)
	if scope != "all" {
		return Workflow{Name: "rotation-due", Phase: "Succeeded", Changes: f.dueChange}, nil
	}
	for _, n := range names {
		if n == f.skip {
			continue
		}
		s := f.snap[n]
		f.snap[n] = Snapshot{Version: s.Version + 1, RotatedAt: t0}
	}
	return Workflow{Name: "rotation-all", Phase: "Succeeded", Changes: len(names)}, nil
}
func (f *fakeLab) PreviousAndNewAccepted(context.Context) (map[string]bool, error) {
	return f.both, nil
}
func (f *fakeLab) SSOWithNewSecret(context.Context) (map[string]bool, error) { return f.sso, nil }
func (f *fakeLab) Credentials(context.Context) (Credentials, error)          { return f.creds, nil }
func (f *fakeLab) PlanChanges(context.Context) (int, error)                  { return f.plan, nil }
func (f *fakeLab) SecretAgeVerdict(context.Context) (checks.Verdict, error)  { return f.age, nil }
func (f *fakeLab) CanaryFound(context.Context) (bool, error)                 { return f.leak, nil }

func TestFullRotationPasses(t *testing.T) {
	f := newLab()
	rep, err := Evaluate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if strings.Join(f.submitted, ",") != "all,due" {
		t.Errorf("submissions %v, want all then due", f.submitted)
	}
}

func TestFailures(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(f *fakeLab)
		want    string
	}{
		"not rotated":       {func(f *fakeLab) { f.skip = "keycloak-db" }, "keycloak-db has no new value"},
		"no grace":          {func(f *fakeLab) { f.both["harbor"] = false }, "client harbor does not accept"},
		"SSO broken":        {func(f *fakeLab) { f.sso["openbao"] = false }, "openbao does not accept"},
		"SSO probe failed":  {func(f *fakeLab) { f.probes.SSOFailures["argocd"] = 2 }, "2 sign-on probes of argocd"},
		"audit probe":       {func(f *fakeLab) { f.probes.AuditFailures = 1 }, "audit 1"},
		"pull outside":      {func(f *fakeLab) { f.probes.PullFailures = []PullFailure{{At: t0, RetrySucceeded: true}} }, "registry pull failed"},
		"two keys":          {func(f *fakeLab) { f.creds.RGWKeys["officina-rgw-admin"] = 2 }, "officina-rgw-admin holds 2"},
		"two db roles":      {func(f *fakeLab) { f.creds.DatabaseRoles = 2 }, "2 database login roles"},
		"second run change": {func(f *fakeLab) { f.dueChange = 1 }, "second run"},
		"plan changes":      {func(f *fakeLab) { f.plan = 3 }, "plan reports 3"},
		"secret age":        {func(f *fakeLab) { f.age = checks.Fail }, "smoke.secret-age is fail"},
		"leak":              {func(f *fakeLab) { f.leak = true }, "secret value was found"},
	} {
		f := newLab()
		c.breakIt(f)
		rep, err := Evaluate(context.Background(), f)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
			t.Errorf("%s: verdict %s, %v; want fail with %q", name, rep.Verdict, rep.Observations, c.want)
		}
	}
}

func TestPullFailureDuringARestartPasses(t *testing.T) {
	f := newLab()
	f.probes.PullFailures = []PullFailure{{At: t0, DuringRestart: true, RetrySucceeded: true}}
	if rep, _ := Evaluate(context.Background(), f); rep.Verdict != checks.Pass {
		t.Errorf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

func TestLabWithoutRotationFails(t *testing.T) {
	rep, err := Evaluate(context.Background(), &LabSource{})
	if err != nil || rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, %v", rep.Verdict, err)
	}
}

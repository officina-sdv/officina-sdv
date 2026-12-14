// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planreadonly

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

var (
	cmObj    = confkit.Object{Resource: "configmaps", Namespace: "officina-system", Name: "lab-settings"}
	alertsCM = confkit.Object{Resource: "configmaps", Namespace: "officina-system", Name: "break-glass-alerts"}
)

// simLab simulates a lab whose plan may misbehave.
type simLab struct {
	installed      bool
	firstPlan      bool
	writesServer   bool
	writesCluster  bool
	holdsLock      bool
	uploadsPending bool
	events         int
	alerts         int
	pending        []string
	plans          [][]string
	cleared        bool
	blocked        bool
}

func (l *simLab) Run(_ context.Context, _ io.Reader, args ...string) (labkit.DeployerResult, error) {
	l.plans = append(l.plans, args)
	if !l.installed {
		l.firstPlan = true
	}
	unverified := len(args) > 1 && args[1] == "--unverified-identity"
	if unverified {
		l.events++
		l.alerts++
	}
	if l.uploadsPending {
		l.pending = nil
	}
	return labkit.DeployerResult{}, nil
}

func (l *simLab) Installed(context.Context) (bool, error) { return l.installed, nil }

func (l *simLab) Snapshot(_ context.Context, installed bool) (Snapshot, error) {
	files := map[string]string{"/etc/hosts": "f 644"}
	if l.writesServer && len(l.plans) > 0 {
		files["/var/lib/officina/run.lock"] = "f 600"
	}
	s := Snapshot{Servers: map[string]confkit.ServerSnapshot{"node1": {Files: files}}, Pending: append([]string{}, l.pending...)}
	if installed {
		s.Cluster = confkit.ClusterSnapshot{cmObj: "a", alertsCM: string(rune('a' + l.alerts))}
		if l.writesCluster && len(l.plans) > 0 {
			s.Cluster[cmObj] = "b"
		}
		s.Events = l.events
		s.Records = []string{"records/lab1/2026/10/01M5.json"}
	}
	return s, nil
}

func (l *simLab) HeldLocks(context.Context) ([]string, error) {
	if l.holdsLock {
		return []string{RunLease}, nil
	}
	return nil, nil
}
func (l *simLab) ClearInstallState() error         { l.cleared = true; return nil }
func (l *simLab) FirstPlanRecorded() (bool, error) { return l.firstPlan, nil }
func (l *simLab) PlacePendingRecord() (func() error, error) {
	l.pending = []string{"conf.json"}
	return func() error { l.pending = nil; return nil }, nil
}
func (l *simLab) BlockIdentityProvider(context.Context) (func() error, error) {
	l.blocked = true
	return func() error { l.blocked = false; return nil }, nil
}

func evaluate(t *testing.T, l *simLab) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestFreshLabPlanIsReadOnly(t *testing.T) {
	l := &simLab{}
	rep := evaluate(t, l)
	if rep.Verdict != checks.Pass || !l.cleared || len(l.plans) != 2 {
		t.Fatalf("verdict %s, %v, plans %v", rep.Verdict, rep.Observations, l.plans)
	}
}

func TestInstalledLabPlanIsReadOnly(t *testing.T) {
	l := &simLab{installed: true}
	rep := evaluate(t, l)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if len(l.plans) != 5 || l.plans[4][1] != "--unverified-identity" || l.blocked {
		t.Errorf("plans %v, identity provider still blocked %t", l.plans, l.blocked)
	}
	if len(rep.Details["cases"].([]CaseResult)) != 5 {
		t.Errorf("cases = %+v", rep.Details["cases"])
	}
}

func TestPlanReadOnlyFailures(t *testing.T) {
	cases := map[string]struct {
		lab  *simLab
		want string
	}{
		"server write":     {&simLab{writesServer: true}, "changed servers"},
		"cluster write":    {&simLab{installed: true, writesCluster: true}, "plan changed configmaps officina-system/lab-settings"},
		"lock held":        {&simLab{installed: true, holdsLock: true}, "officina-bootloader-run is still held"},
		"pending uploaded": {&simLab{installed: true, uploadsPending: true}, "pending evidence records changed"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rep := evaluate(t, c.lab)
			if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, observations %v, want %q", rep.Verdict, rep.Observations, c.want)
			}
		})
	}
}

type noFirstPlan struct{ simLab }

func (n *noFirstPlan) FirstPlanRecorded() (bool, error) { return false, nil }

func TestFreshPlanMustRecordFirstPlan(t *testing.T) {
	rep, err := Evaluate(context.Background(), &noFirstPlan{})
	if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "firstPlanAt") {
		t.Errorf("verdict %s, err %v, %v", rep.Verdict, err, rep.Observations)
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}

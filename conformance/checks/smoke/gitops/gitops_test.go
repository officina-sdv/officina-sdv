// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package gitops

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

const rev = "0123456789abcdef0123456789abcdef01234567"

var t0 = time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)

// oldRev is a revision an upgraded lab ran before rev.
const oldRev = "fedcba9876543210fedcba9876543210fedcba98"

// waveNames are the root chart's wave labels by sync wave.
var waveNames = []string{"namespaces", "secrets", "databases", "identity", "tools", "clients", "api"}

func app(name string, wave int, child bool, deployed time.Time, resources int) *unstructured.Unstructured {
	res := make([]any, resources)
	for i := range res {
		res[i] = map[string]any{"kind": "ConfigMap", "name": "x"}
	}
	u := labkittest.Object("argoproj.io/v1alpha1", "Application", "argocd", name, map[string]any{
		"status": map[string]any{
			"sync":      map[string]any{"status": "Synced", "revision": rev},
			"health":    map[string]any{"status": "Healthy"},
			"resources": res,
			"history":   []any{map[string]any{"deployedAt": deployed.Format(time.RFC3339), "revision": rev, "id": int64(0)}},
		},
	})
	if child {
		u.SetAnnotations(map[string]string{waveAnnotation: string(rune('0' + wave))})
		u.SetLabels(map[string]string{waveLabel: waveNames[wave]})
	}
	return u
}

// deployment is one operation history entry.
type deployment struct {
	revision       string
	started, ended time.Time
}

// withHistory replaces an application's operation history.
func withHistory(u *unstructured.Unstructured, ds ...deployment) *unstructured.Unstructured {
	h := make([]any, 0, len(ds))
	for i, d := range ds {
		h = append(h, map[string]any{"revision": d.revision, "deployStartedAt": d.started.Format(time.RFC3339),
			"deployedAt": d.ended.Format(time.RFC3339), "id": int64(i)})
	}
	_ = unstructured.SetNestedSlice(u.Object, h, "status", "history")
	return u
}

// rootRollout is the root application's sync at the lab's revision, during
// which it applied the waves in order.
func rootRollout() *unstructured.Unstructured {
	return withHistory(app("officina-sdv", 0, false, t0, 7), deployment{rev, t0, t0.Add(30 * time.Minute)})
}

func goodApps() []runtime.Object {
	return []runtime.Object{
		rootRollout(),
		app("namespaces", 0, true, t0.Add(time.Minute), 3),
		app("secret-stores", 1, true, t0.Add(5*time.Minute), 2),
		app("object-store", 2, true, t0.Add(9*time.Minute), 4),
		app("databases", 2, true, t0.Add(10*time.Minute), 4),
		app("api", 6, true, t0.Add(20*time.Minute), 0),
	}
}

func evaluate(t *testing.T, objs ...runtime.Object) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), kubeSource{labkittest.Kube(objs...)}, rev)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestHealthyApplicationsPass(t *testing.T) {
	rep := evaluate(t, goodApps()...)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if apps := rep.Details["applications"].([]Application); len(apps) != 6 || apps[len(apps)-1].Name != "api" {
		t.Errorf("applications = %+v", apps)
	}
}

func TestGitOpsFailures(t *testing.T) {
	outOfSync := app("tools", 4, true, t0.Add(15*time.Minute), 1)
	_ = unstructured.SetNestedField(outOfSync.Object, "OutOfSync", "status", "sync", "status")
	atOldRev := app("clients", 5, true, t0.Add(16*time.Minute), 1)
	_ = unstructured.SetNestedField(atOldRev.Object, "fedcba", "status", "sync", "revision")
	// At the current revision, a clients-wave application finished its
	// deployment before a databases-wave one started.
	early := withHistory(app("clients", 5, true, t0, 1), deployment{rev, t0.Add(3 * time.Minute), t0.Add(4 * time.Minute)})
	late := withHistory(app("keycloak-db", 2, true, t0, 1), deployment{rev, t0.Add(11 * time.Minute), t0.Add(12 * time.Minute)})
	// A child whose sync wave is not the wave of its label.
	misdeclared := app("identity", 3, true, t0.Add(12*time.Minute), 1)
	misdeclared.SetAnnotations(map[string]string{waveAnnotation: "5"})
	cases := map[string]struct {
		objs []runtime.Object
		want string
	}{
		"out of sync":  {append(goodApps(), outOfSync), "OutOfSync"},
		"old revision": {append(goodApps(), atOldRev), "revision"},
		"current revision out of order": {append(goodApps(), early, late),
			"clients (wave 5) was deployed at the current revision before keycloak-db (wave 2)"},
		"wave annotation differs from the label": {append(goodApps(), misdeclared),
			"identity has sync wave 5, want 3 (wave identity)"},
		"two roots":        {append(goodApps(), app("other-root", 0, false, t0, 1)), "2 root applications"},
		"wave 6 not empty": {append(goodApps()[:5], app("api", 6, true, t0.Add(20*time.Minute), 1)), "wave 6 application api"},
		"no wave 6":        {goodApps()[:5], "no wave 6"},
		"waves out of order": {append(goodApps(), app("identity", 3, true, t0.Add(2*time.Minute), 1)),
			"identity (wave 3) was deployed at the current revision before"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rep := evaluate(t, c.objs...)
			if rep.Verdict != checks.Fail {
				t.Fatalf("verdict %s, want fail", rep.Verdict)
			}
			if !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("observations %v do not mention %q", rep.Observations, c.want)
			}
		})
	}
}

// An upgraded lab: the admission application (wave 0) was added at the
// current revision, long after the other applications were first deployed
// at an earlier one. The waves are judged on the current revision only: the
// applications that changed at it were deployed after admission, in order,
// and those that did not change keep only older entries.
func TestUpgradedLabIsJudgedOnTheCurrentRevision(t *testing.T) {
	old := t0.Add(-30 * 24 * time.Hour)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	objs := []runtime.Object{
		withHistory(app("officina-sdv", 0, false, t0, 7), deployment{oldRev, old, old.Add(30 * time.Minute)}, deployment{rev, at(0), at(11)}),
		withHistory(app("namespaces", 0, true, t0, 3), deployment{oldRev, old, old.Add(time.Minute)}),
		withHistory(app("admission", 0, true, t0, 3), deployment{rev, at(1), at(2)}),
		withHistory(app("secret-stores", 1, true, t0, 2), deployment{oldRev, old.Add(5 * time.Minute), old.Add(6 * time.Minute)}),
		withHistory(app("object-store", 2, true, t0, 4),
			deployment{oldRev, old.Add(9 * time.Minute), old.Add(10 * time.Minute)}, deployment{rev, at(4), at(6)}),
		withHistory(app("officina-smoke", 5, true, t0, 4), deployment{rev, at(9), at(10)}),
		withHistory(app("api", 6, true, t0, 0), deployment{oldRev, old.Add(20 * time.Minute), old.Add(20 * time.Minute)}),
	}
	rep := evaluate(t, objs...)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

// The live upgrade of 2026-11-26: only the audit application (wave 4) changed
// at the revision and was deployed during the root's sync, which applied the
// waves in order. The unchanged object-store application (wave 2) was synced
// at the revision only afterwards (a full sync, because its source had
// changed), outside the root's rollout, after its own drift or by a later
// sync of the root. That later sync is not part of the ordered rollout and
// is not compared with it.
func TestEarlierWaveSyncedOutsideTheRootsRolloutIsNotCompared(t *testing.T) {
	old := t0.Add(-24 * time.Hour)
	at := func(m, s int) time.Time {
		return time.Date(2026, 11, 26, 12, m, s, 0, time.UTC)
	}
	children := func(objectStore deployment) []runtime.Object {
		return []runtime.Object{
			withHistory(app("namespaces", 0, true, t0, 3), deployment{oldRev, old, old.Add(time.Minute)}),
			withHistory(app("secret-stores", 1, true, t0, 2), deployment{oldRev, old.Add(2 * time.Minute), old.Add(3 * time.Minute)}),
			withHistory(app("object-store", 2, true, t0, 4), deployment{oldRev, old.Add(4 * time.Minute), old.Add(6 * time.Minute)}, objectStore),
			withHistory(app("audit", 4, true, t0, 5), deployment{oldRev, old.Add(8 * time.Minute), old.Add(9 * time.Minute)},
				deployment{rev, at(31, 50), at(32, 20)}),
			withHistory(app("api", 6, true, t0, 0), deployment{oldRev, old.Add(10 * time.Minute), old.Add(10 * time.Minute)}),
		}
	}
	rootOld := deployment{oldRev, old, old.Add(11 * time.Minute)}
	rollout := deployment{rev, at(31, 0), at(32, 40)}
	cases := map[string][]runtime.Object{
		// The root's only sync at the revision ended before object-store's.
		"after the root's sync": append(children(deployment{rev, at(34, 0), at(34, 30)}),
			withHistory(app("officina-sdv", 0, false, t0, 7), rootOld, rollout)),
		// A later sync of the root at the same revision re-applied
		// object-store: a rollout of its own.
		"during a later sync of the root": append(children(deployment{rev, at(34, 0), at(34, 30)}),
			withHistory(app("officina-sdv", 0, false, t0, 7), rootOld, rollout, deployment{rev, at(33, 55), at(34, 40)})),
	}
	for name, objs := range cases {
		t.Run(name, func(t *testing.T) {
			if rep := evaluate(t, objs...); rep.Verdict != checks.Pass {
				t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
			}
		})
	}

	// The same applications, with object-store deployed during the root's
	// rollout after audit was deployed: a real inversion of the waves.
	inverted := append(children(deployment{rev, at(32, 25), at(32, 35)}),
		withHistory(app("officina-sdv", 0, false, t0, 7), rootOld, rollout))
	rep := evaluate(t, inverted...)
	if rep.Verdict != checks.Fail {
		t.Fatalf("inversion during the rollout: verdict %s, want fail", rep.Verdict)
	}
	if want := "application audit (wave 4) was deployed at the current revision before object-store (wave 2) started"; !strings.Contains(strings.Join(rep.Observations, "\n"), want) {
		t.Errorf("observations %v do not mention %q", rep.Observations, want)
	}
}

// An application with nothing to deploy (the empty wave 6) can be Synced and
// Healthy at the lab's revision without any sync operation, so its history
// is empty. Its state is judged by sync, health and revision, not by history.
func TestSyncedApplicationWithoutHistoryPasses(t *testing.T) {
	objs := goodApps()
	api := objs[len(objs)-1].(*unstructured.Unstructured)
	unstructured.RemoveNestedField(api.Object, "status", "history")
	rep := evaluate(t, objs...)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	// Without history, the sync state still decides.
	_ = unstructured.SetNestedField(api.Object, "OutOfSync", "status", "sync", "status")
	if rep := evaluate(t, objs...); rep.Verdict != checks.Fail {
		t.Fatalf("out-of-sync application without history: verdict %s, want fail", rep.Verdict)
	}
}

func TestRevisionIsRequired(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict without a revision = %s, want error", res.Verdict)
	}
	env := &checks.Env{Options: map[string]string{OptionGitRevision: rev}}
	if res := checks.Execute(context.Background(), Check, env); res.Verdict != checks.Error {
		t.Errorf("verdict without a cluster = %s, want error", res.Verdict)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const earlierRev = "fedcba9876543210fedcba9876543210fedcba98"

// rootApplication is the root Application as stage 3 installs it: the
// revision of the root chart and the revision it passes to its children.
func rootApplication(rev string) *unstructured.Unstructured {
	u := application(stages.RootApplication, "Synced", "Healthy", rev)
	_ = unstructured.SetNestedField(u.Object, rev, "spec", "source", "targetRevision")
	_ = unstructured.SetNestedField(u.Object, rev, "spec", "source", "helm", "valuesObject", "git", "revision")
	_ = unstructured.SetNestedField(u.Object, "lab.example", "spec", "source", "helm", "valuesObject", "lab", "dnsZone")
	return u
}

func rootRevisions(t *testing.T, dyn *dynfake.FakeDynamicClient) (chart, children, zone string) {
	t.Helper()
	u, err := dyn.Resource(appGVR).Namespace("argocd").Get(context.Background(), stages.RootApplication, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	chart, _, _ = unstructured.NestedString(u.Object, "spec", "source", "targetRevision")
	children, _, _ = unstructured.NestedString(u.Object, "spec", "source", "helm", "valuesObject", "git", "revision")
	zone, _, _ = unstructured.NestedString(u.Object, "spec", "source", "helm", "valuesObject", "lab", "dnsZone")
	return chart, children, zone
}

func quick() stages.Poller {
	return stages.Poller{Timeout: 60 * time.Millisecond, Interval: time.Millisecond}
}

func writes(dyn *dynfake.FakeDynamicClient) []string {
	var out []string
	for _, a := range dyn.Actions() {
		if a.GetVerb() != "get" && a.GetVerb() != "list" {
			out = append(out, a.GetVerb())
		}
	}
	return out
}

// A lab without the root Application has no admission from Git yet: nothing
// to move and nothing to wait for.
func TestAdmissionFirstDoesNothingBeforeGitOps(t *testing.T) {
	dyn := gitopsCluster()
	admitted := 0
	res, err := stages.AdmissionFirst(context.Background(), dyn, gitRev, func() error { admitted++; return nil }, quick())
	if err != nil {
		t.Fatal(err)
	}
	if res.Moved || res.Pending != "" || admitted != 0 || len(writes(dyn)) != 0 {
		t.Errorf("result %+v, admitted %d, writes %v", res, admitted, writes(dyn))
	}
}

// On an installed lab at an earlier revision the root Application is moved to
// the run's revision, the chart and what it passes to its children, and the
// step returns once the admission Application is reconciled there.
func TestAdmissionFirstMovesTheRootAndWaitsForAdmission(t *testing.T) {
	dyn := gitopsCluster(rootApplication(earlierRev), application("admission", "Synced", "Healthy", earlierRev))
	// Argo CD reconciles the admission Application once the root has moved.
	dyn.PrependReactor("patch", "applications", func(k8stesting.Action) (bool, runtime.Object, error) {
		go func() {
			time.Sleep(5 * time.Millisecond)
			_ = dyn.Tracker().Update(appGVR, application("admission", "Synced", "Healthy", gitRev), "argocd")
		}()
		return false, nil, nil
	})
	admitted := 0
	res, err := stages.AdmissionFirst(context.Background(), dyn, gitRev, func() error { admitted++; return nil }, quick())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Moved || res.From != earlierRev || res.Pending != "" || admitted != 1 {
		t.Errorf("result %+v, admitted %d", res, admitted)
	}
	chart, children, zone := rootRevisions(t, dyn)
	if chart != gitRev || children != gitRev {
		t.Errorf("root Application: chart at %s, children at %s, want both at %s", chart, children, gitRev)
	}
	if zone != "lab.example" {
		t.Errorf("the move changed another value of the root Application: lab.dnsZone = %q", zone)
	}
}

// The plan decides: a move the run's plan does not list is not made.
func TestAdmissionFirstNeedsThePlan(t *testing.T) {
	dyn := gitopsCluster(rootApplication(earlierRev), application("admission", "Synced", "Healthy", earlierRev))
	refused := errors.New("not in the plan")
	_, err := stages.AdmissionFirst(context.Background(), dyn, gitRev, func() error { return refused }, quick())
	if !errors.Is(err, refused) {
		t.Fatalf("error %v, want the plan's refusal", err)
	}
	if chart, children, _ := rootRevisions(t, dyn); chart != earlierRev || children != earlierRev || len(writes(dyn)) != 0 {
		t.Errorf("moved without the plan: chart %s, children %s, writes %v", chart, children, writes(dyn))
	}
}

// A root Application already at the revision is not written; the step still
// waits for the admission Application (a rerun after a failed run).
func TestAdmissionFirstAtTheRevisionOnlyWaits(t *testing.T) {
	dyn := gitopsCluster(rootApplication(gitRev), application("admission", "Synced", "Healthy", gitRev))
	admitted := 0
	res, err := stages.AdmissionFirst(context.Background(), dyn, gitRev, func() error { admitted++; return nil }, quick())
	if err != nil {
		t.Fatal(err)
	}
	if res.Moved || res.Pending != "" || admitted != 0 || len(writes(dyn)) != 0 {
		t.Errorf("result %+v, admitted %d, writes %v", res, admitted, writes(dyn))
	}
}

// When the admission Application does not get there in time the step reports
// what it last saw and does not fail: the stage goes on as it did before, and
// the later phases can still repair what keeps Argo CD from reconciling.
func TestAdmissionFirstReportsWhatIsPending(t *testing.T) {
	cases := map[string]struct {
		admission *unstructured.Unstructured
		want      string
	}{
		"another revision": {application("admission", "Synced", "Healthy", earlierRev), "admission (Synced, Healthy, fedcba987654)"},
		"out of sync":      {application("admission", "OutOfSync", "Healthy", gitRev), "admission (OutOfSync, Healthy"},
		"not created":      {nil, "admission does not exist"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			objs := []runtime.Object{rootApplication(earlierRev)}
			if c.admission != nil {
				objs = append(objs, c.admission)
			}
			dyn := gitopsCluster(objs...)
			res, err := stages.AdmissionFirst(context.Background(), dyn, gitRev, func() error { return nil }, quick())
			if err != nil {
				t.Fatalf("error %v, want none: the stage must go on", err)
			}
			if !res.Moved || !strings.Contains(res.Pending, c.want) {
				t.Errorf("result %+v, want pending %q", res, c.want)
			}
		})
	}
}

// A cancelled run stops.
func TestAdmissionFirstStopsWhenCancelled(t *testing.T) {
	dyn := gitopsCluster(rootApplication(gitRev), application("admission", "OutOfSync", "Progressing", gitRev))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := stages.AdmissionFirst(ctx, dyn, gitRev, func() error { return nil }, stages.Poller{Timeout: time.Minute, Interval: time.Millisecond}); !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want the cancellation", err)
	}
}

// Stage 3 brings the admission policies to the run's revision before it
// touches the secret store's release, and admits the move of the root
// Application through the plan as the update the last phase completes.
func TestStage3BringsAdmissionForwardBeforeTheSecretStore(t *testing.T) {
	plans := map[string][]byte{
		"bootstrap":  tofuPlanJSON(t, "helm_release.openbao=update"),
		"foundation": tofuPlanJSON(t, "helm_release.root_app[0]=update"),
	}
	s, events, _, _ := newStage3(t, plans)
	var admitErr error
	s.Steps.AdmissionFirst = func(_ context.Context, admit func() error) error {
		*events = append(*events, "admission")
		admitErr = admit()
		return nil
	}
	p := stage3Plan()
	for _, r := range []string{"helm_release.openbao", "helm_release.root_app[0]"} {
		p.Infrastructure.Changes = append(p.Infrastructure.Changes, planner.InfraChange{Stage: "stage3", Resource: r, Action: "update"})
	}
	reg, _ := stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	if _, err := reg.Run(context.Background(), p); err != nil {
		var nir *stages.NotInReleaseError
		if !errors.As(err, &nir) {
			t.Fatalf("run: %v", err)
		}
	}
	if admitErr != nil {
		t.Errorf("the planned update of the root Application was refused: %v", admitErr)
	}
	admission, bootstrap := slices.Index(*events, "admission"), slices.Index(*events, "plan:bootstrap")
	if admission < 0 || bootstrap < 0 || admission > bootstrap {
		t.Errorf("order %v: admission must come before the secret store's release", *events)
	}
	if secrets := slices.Index(*events, "secrets"); admission < secrets {
		t.Errorf("order %v: admission comes after the namespaces and secrets", *events)
	}

	// Without the update in the plan the move is refused.
	s, events, _, _ = newStage3(t, nil)
	s.Steps.AdmissionFirst = func(_ context.Context, admit func() error) error { return admit() }
	reg, _ = stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	_, err := reg.Run(context.Background(), stage3Plan())
	var u *stages.UnplannedChangeError
	if !errors.As(err, &u) || u.Resource != "helm_release.root_app[0]" {
		t.Fatalf("run: %v, want the unplanned update of the root Application", err)
	}
	if slices.Contains(*events, "plan:bootstrap") {
		t.Errorf("continued after the refusal: %v", *events)
	}
}

func TestStage3NeedsTheAdmissionStep(t *testing.T) {
	s, _, _, _ := newStage3(t, nil)
	s.Steps.AdmissionFirst = nil
	reg, _ := stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	if _, err := reg.Run(context.Background(), stage3Plan()); err == nil || !strings.Contains(err.Error(), "AdmissionFirst") {
		t.Errorf("missing step: %v", err)
	}
}

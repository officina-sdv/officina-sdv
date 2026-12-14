// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package secretage

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

var now = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

const repoInventory = "../../../../" + InventoryPath

// fakeSource is a healthy lab: every entry rotated a day ago.
type fakeSource struct {
	inv       []Entry
	rotatedAt map[string]time.Time
	expiry    map[string]time.Time
	clientErr map[string]error
	keys      map[string]int
	running   bool
	paths     []string
	last      *Run
	labAge    time.Duration
	stage3    time.Time
	metaErr   error
	// noConformance makes the fake a lab without conformance.enabled.
	noConformance bool
}

func newFake(t *testing.T) *fakeSource {
	t.Helper()
	inv, err := LoadInventory(repoInventory)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSource{inv: inv, rotatedAt: map[string]time.Time{}, expiry: map[string]time.Time{}, keys: map[string]int{},
		last:   &Run{Name: "officina-secret-rotation-1730432400", Phase: "Succeeded", FinishedAt: now.Add(-9 * time.Hour)},
		labAge: 10 * 24 * time.Hour, stage3: now.AddDate(0, 0, -10)}
	for _, e := range inv {
		if e.Path != "" {
			f.rotatedAt[e.Path] = now.AddDate(0, 0, -1)
			f.paths = append(f.paths, e.Path)
		}
	}
	f.paths = append(f.paths, "kv/officina/smoke/canary", "kv/officina/harbor/robots/officina-ci")
	return f
}

func (f *fakeSource) Inventory(context.Context) ([]Entry, error) { return f.inv, nil }
func (f *fakeSource) MaxAgeDays(context.Context) (int, error)    { return 30, nil }
func (f *fakeSource) RotatedAt(_ context.Context, p string) (time.Time, bool, error) {
	t, ok := f.rotatedAt[p]
	return t, ok, f.metaErr
}
func (f *fakeSource) ClientSecret(_ context.Context, e Entry) (ClientSecret, error) {
	if err := f.clientErr[e.Name]; err != nil {
		return ClientSecret{}, err
	}
	return ClientSecret{RotatedSecretExpiry: f.expiry[e.Name]}, nil
}

// A grace part that is not applicable passes and keeps its reason in the
// details; an unavailable one still fails.
func TestNotApplicableGracePart(t *testing.T) {
	f := newFake(t)
	f.clientErr = map[string]error{"keycloak-handshake-client": fmt.Errorf("%w: the master realm uses the same 24-hour rotation policy", ErrNotApplicable)}
	rep := evaluate(t, f)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	secrets, _ := rep.Details["secrets"].([]SecretResult)
	i := slices.IndexFunc(secrets, func(s SecretResult) bool { return s.Name == "keycloak-handshake-client" })
	if i < 0 || !strings.Contains(secrets[i].GraceNotApplicable, "24-hour rotation policy") || secrets[i].AgeDays == 0 && secrets[i].MaxAgeDays == 0 {
		t.Errorf("handshake client result %+v, want the age and the not-applicable reason", secrets)
	}
	f.clientErr["keycloak-handshake-client"] = fmt.Errorf("%w: needs read access", ErrUnavailable)
	if rep := evaluate(t, f); rep.Verdict != checks.Fail || !observed(rep, "keycloak-handshake-client client secret") {
		t.Errorf("unavailable grace part: verdict %s, %v", rep.Verdict, rep.Observations)
	}
}
func (f *fakeSource) RGWKeyCount(_ context.Context, uid string) (int, error) {
	if n, ok := f.keys[uid]; ok {
		return n, nil
	}
	return 1, nil
}
func (f *fakeSource) RotationRunning(context.Context) (bool, error)      { return f.running, nil }
func (f *fakeSource) KVPaths(context.Context) ([]string, error)          { return f.paths, nil }
func (f *fakeSource) LastScheduledRun(context.Context) (*Run, error)     { return f.last, nil }
func (f *fakeSource) LabAge(context.Context) (time.Duration, error)      { return f.labAge, nil }
func (f *fakeSource) Stage3StartedAt(context.Context) (time.Time, error) { return f.stage3, nil }
func (f *fakeSource) Now() time.Time                                     { return now }

func evaluate(t *testing.T, f *fakeSource) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func observed(rep checks.Report, s string) bool {
	for _, o := range rep.Observations {
		if strings.Contains(o, s) {
			return true
		}
	}
	return false
}

func TestHealthyLabPasses(t *testing.T) {
	rep := evaluate(t, newFake(t))
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	for _, k := range []string{"secrets", "unlisted", "lastScheduledRun", "harborAdminRotated"} {
		if _, ok := rep.Details[k]; !ok {
			t.Errorf("details lack %s", k)
		}
	}
}

func TestFailures(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(f *fakeSource)
		want    string
	}{
		"too old": {func(f *fakeSource) { f.rotatedAt["kv/officina/sso/harbor"] = now.AddDate(0, 0, -31) }, "sso-harbor is 31.0 days old"},
		"missing": {func(f *fakeSource) { delete(f.rotatedAt, "kv/officina/rgw/audit-collector") }, "rgw-audit-collector: no entry"},
		"grace": {func(f *fakeSource) {
			f.expiry["sso-openbao"] = now.AddDate(0, 0, -1).Add(25 * time.Hour)
		}, "sso-openbao: the previous client secret"},
		"two keys":       {func(f *fakeSource) { f.keys["officina-audit-collector"] = 2 }, "holds 2 access keys"},
		"unlisted path":  {func(f *fakeSource) { f.paths = append(f.paths, "kv/officina/other/thing") }, "kv/officina/other/thing is not in the inventory"},
		"no scheduled":   {func(f *fakeSource) { f.last = nil }, "never ran"},
		"stale schedule": {func(f *fakeSource) { f.last.FinishedAt = now.Add(-27 * time.Hour) }, "want Succeeded within"},
		"failed run":     {func(f *fakeSource) { f.last.Phase = "Failed" }, "is Failed"},
		"harbor admin": {func(f *fakeSource) {
			f.rotatedAt["kv/officina/harbor/admin"] = f.stage3.Add(-time.Minute)
		}, "harbor-admin was not rotated"},
		"none without reason": {func(f *fakeSource) {
			for i := range f.inv {
				if f.inv[i].Name == "rgw-sts-key" {
					f.inv[i].Reason = ""
				}
			}
		}, "rgw-sts-key is not rotated and has no reason"},
	} {
		f := newFake(t)
		c.breakIt(f)
		rep := evaluate(t, f)
		if rep.Verdict != checks.Fail || !observed(rep, c.want) {
			t.Errorf("%s: verdict %s, observations %v; want fail with %q", name, rep.Verdict, rep.Observations, c.want)
		}
	}
}

func TestTwoKeysDuringARotationPass(t *testing.T) {
	f := newFake(t)
	f.keys["officina-rgw-admin"], f.running = 2, true
	if rep := evaluate(t, f); rep.Verdict != checks.Pass {
		t.Errorf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

func TestYoungLabNeedsNoScheduledRun(t *testing.T) {
	f := newFake(t)
	f.labAge, f.last = 3*time.Hour, nil
	f.stage3 = now.Add(-2 * time.Hour)
	for p := range f.rotatedAt {
		f.rotatedAt[p] = now.Add(-time.Hour)
	}
	if rep := evaluate(t, f); rep.Verdict != checks.Pass {
		t.Errorf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

func TestMetadataUnavailableFails(t *testing.T) {
	f := newFake(t)
	f.metaErr = needs("a metadata-only secret store credential for the runner")
	if rep := evaluate(t, f); rep.Verdict != checks.Fail || !observed(rep, "metadata-only") {
		t.Errorf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

func workflow(name, phase, finished string, cron bool) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Workflow",
		"metadata": map[string]any{"name": name, "namespace": "officina-handshake"},
		"status":   map[string]any{"phase": phase, "finishedAt": finished},
	}}
	if cron {
		u.SetLabels(map[string]string{"workflows.argoproj.io/cron-workflow": RotationWorkflow})
	}
	return u
}

func TestLabSourceReadsTheScheduleAndTheLabAge(t *testing.T) {
	scheme := runtime.NewScheme()
	root := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
		"metadata": map[string]any{"name": "officina-sdv", "namespace": "argocd"},
		"spec":     map[string]any{"source": map[string]any{"helm": map[string]any{"valuesObject": map[string]any{"secrets": map[string]any{"maxAgeDays": int64(45)}}}}},
	}}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme,
		map[schema.GroupVersionResource]string{WorkflowGVR: "WorkflowList", labkit.ApplicationGVR: "ApplicationList"}, root,
		workflow("officina-secret-rotation-1", "Succeeded", now.Add(-30*time.Hour).Format(time.RFC3339), true),
		workflow("officina-secret-rotation-2", "Failed", now.Add(-6*time.Hour).Format(time.RFC3339), true),
		workflow("officina-secret-rotation-manual", "Running", "", false),
		workflow("other", "Succeeded", now.Format(time.RFC3339), false))
	core := fake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", CreationTimestamp: metav1.NewTime(now.AddDate(0, 0, -3))}})
	s := &LabSource{RepoRoot: "../../../..", Kube: &labkit.Kube{Core: core, Dynamic: dyn}, Clock: func() time.Time { return now }}
	last, err := s.LastScheduledRun(context.Background())
	if err != nil || last == nil || last.Name != "officina-secret-rotation-2" || last.Phase != "Failed" {
		t.Fatalf("last run %+v, err %v", last, err)
	}
	if running, _ := s.RotationRunning(context.Background()); !running {
		t.Error("the running rotation was not seen")
	}
	if n, err := s.MaxAgeDays(context.Background()); err != nil || n != 45 {
		t.Errorf("maximum age %d, err %v; want 45 from the root application", n, err)
	}
	if age, _ := s.LabAge(context.Background()); age != 72*time.Hour {
		t.Errorf("lab age %s", age)
	}
	inv, err := s.Inventory(context.Background())
	if err != nil || len(inv) == 0 {
		t.Fatalf("inventory: %d entries, %v", len(inv), err)
	}
	rep, err := Evaluate(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail {
		t.Errorf("verdict %s without secret-store access, want fail", rep.Verdict)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/charts"
)

const testdata = "../../../testdata/charts"

var wantCharts = []string{
	"charts/officina-sdv",
	"charts/officina-sweeper",
	"charts/platform/namespaces",
	"charts/platform/admission",
	"charts/platform/secret-stores",
	"charts/platform/databases",
	"charts/platform/object-store",
	"charts/platform/identity",
	"charts/platform/workflows",
	"charts/platform/audit",
	"charts/platform/handshake",
	"charts/platform/conformance",
	"charts/platform/smoke",
}

const clusterRolePath = "bootloader/tofu/stage3-foundation/values/argocd-clusterrole.yaml"

// fakeRenderer renders fixed manifests per chart (path relative to the root).
type fakeRenderer struct {
	root     string
	rendered map[string]string
	lintErr  map[string]error
	linted   []string
}

func (f *fakeRenderer) rel(dir string) string {
	r, err := filepath.Rel(f.root, dir)
	if err != nil {
		return dir
	}
	return filepath.ToSlash(r)
}

func (f *fakeRenderer) Lint(_ context.Context, dir string) error {
	f.linted = append(f.linted, f.rel(dir))
	return f.lintErr[f.rel(dir)]
}

func (f *fakeRenderer) Render(_ context.Context, dir, _ string) ([]byte, error) {
	return []byte(f.rendered[f.rel(dir)]), nil
}

type fakeValidator struct{ err error }

func (f fakeValidator) Validate(context.Context, []byte) error { return f.err }

const rootManifests = `apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: namespaces
  namespace: argocd
  annotations:
    argocd.argoproj.io/sync-wave: "0"
spec:
  source:
    path: charts/platform/namespaces
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: secret-stores
  namespace: argocd
  annotations:
    argocd.argoproj.io/sync-wave: "1"
spec:
  source:
    path: charts/platform/secret-stores
`

const namespacesManifests = `apiVersion: v1
kind: Namespace
metadata:
  name: kyverno
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: kyverno
`

const secretStoresManifests = `apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: harbor-core
  namespace: harbor
`

const goodClusterRole = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: officina-argocd-controller
rules:
  - apiGroups: [""]
    resources: [namespaces]
    verbs: [get, list, watch, create, update, patch, delete]
  - apiGroups: [networking.k8s.io]
    resources: [networkpolicies]
    verbs: [get, list, watch, create, update, patch, delete]
  - apiGroups: [external-secrets.io]
    resources: [externalsecrets]
    verbs: [get, list, watch, create, update, patch, delete]
`

// repo builds a temporary repository holding the given charts.
func repo(t *testing.T, chartDirs []string, clusterRole string) string {
	t.Helper()
	root := t.TempDir()
	for _, c := range chartDirs {
		dir := filepath.Join(root, filepath.FromSlash(c))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		chart := "apiVersion: v2\nname: " + filepath.Base(c) + "\nversion: 0.1.0\n"
		if err := os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte(chart), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if clusterRole != "" {
		p := filepath.Join(root, filepath.FromSlash(clusterRolePath))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(clusterRole), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func options(root string, r *fakeRenderer, v charts.SchemaValidator) charts.Options {
	return charts.Options{RepoRoot: root, ValuesFile: filepath.Join(root, "lab-values.yaml"), Renderer: r, Validator: v}
}

func renderer(root string) *fakeRenderer {
	return &fakeRenderer{root: root, rendered: map[string]string{
		"charts/officina-sdv":           rootManifests,
		"charts/platform/namespaces":    namespacesManifests,
		"charts/platform/secret-stores": secretStoresManifests,
	}, lintErr: map[string]error{}}
}

func observationsContain(rep checks.Report, s string) bool {
	return slices.ContainsFunc(rep.Observations, func(o string) bool { return strings.Contains(o, s) })
}

func TestExpectedChartList(t *testing.T) {
	got := charts.ExpectedCharts()
	if !slices.Equal(sortedCopy(got), sortedCopy(wantCharts)) {
		t.Fatalf("expected charts: got %v, want %v", got, wantCharts)
	}
}

func TestPreGitOpsNamespaces(t *testing.T) {
	got := charts.PreGitOpsNamespaces()
	for _, ns := range []string{"kube-system", "default", "kube-public", "kube-node-lease", "cilium-secrets",
		"local-path-storage", "cert-manager", "officina-gateway", "officina-system", "openbao", "harbor",
		"external-secrets", "argocd", "officina-sweeper"} {
		if !slices.Contains(got, ns) {
			t.Errorf("%s missing from the namespaces created before GitOps", ns)
		}
	}
	for _, ns := range []string{"kyverno", "keycloak", "rook-ceph", "officina-smoke"} {
		if slices.Contains(got, ns) {
			t.Errorf("%s is created by a GitOps wave, not before", ns)
		}
	}
}

func TestAllChartsPass(t *testing.T) {
	root := repo(t, wantCharts, goodClusterRole)
	r := renderer(root)
	rep, err := charts.Check(context.Background(), options(root, r, fakeValidator{}))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if !slices.Equal(sortedCopy(r.linted), sortedCopy(wantCharts)) {
		t.Errorf("linted %v, want every chart", r.linted)
	}
}

func TestMissingChartFails(t *testing.T) {
	present := slices.DeleteFunc(slices.Clone(wantCharts), func(c string) bool { return c == "charts/platform/audit" })
	root := repo(t, present, goodClusterRole)
	rep, err := charts.Check(context.Background(), options(root, renderer(root), fakeValidator{}))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observationsContain(rep, "charts/platform/audit") {
		t.Fatalf("verdict %s, observations %v: want fail naming the missing chart", rep.Verdict, rep.Observations)
	}
}

func TestLintFailureFails(t *testing.T) {
	root := repo(t, wantCharts, goodClusterRole)
	r := renderer(root)
	r.lintErr["charts/platform/smoke"] = errors.New("[ERROR] Chart.yaml: version is required")
	rep, err := charts.Check(context.Background(), options(root, r, fakeValidator{}))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observationsContain(rep, "charts/platform/smoke") {
		t.Fatalf("verdict %s, observations %v: want fail naming the chart", rep.Verdict, rep.Observations)
	}
}

func TestSchemaValidationFailureFails(t *testing.T) {
	root := repo(t, wantCharts, goodClusterRole)
	rep, err := charts.Check(context.Background(), options(root, renderer(root), fakeValidator{err: errors.New("Deployment x: spec.replicas: expected integer")}))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observationsContain(rep, "spec.replicas") {
		t.Fatalf("verdict %s, observations %v: want fail with the schema error", rep.Verdict, rep.Observations)
	}
}

func TestClusterRoleDifferenceFailsTheCheck(t *testing.T) {
	missing, err := os.ReadFile(filepath.Join(testdata, "clusterrole", "missing.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	root := repo(t, wantCharts, string(missing))
	rep, err := charts.Check(context.Background(), options(root, renderer(root), fakeValidator{}))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observationsContain(rep, "externalsecrets") {
		t.Fatalf("verdict %s, observations %v: want fail naming externalsecrets", rep.Verdict, rep.Observations)
	}
}

func TestNamespaceOrderValid(t *testing.T) {
	apps, err := charts.LoadApplicationsDir(filepath.Join(testdata, "ordering", "valid"))
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 4 {
		t.Fatalf("applications: got %d, want 4", len(apps))
	}
	findings, err := charts.CheckOrder(apps)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %v", findings)
	}
}

func orderFindings(t *testing.T, fixture string) []string {
	t.Helper()
	apps, err := charts.LoadApplicationsDir(filepath.Join(testdata, "ordering", fixture))
	if err != nil {
		t.Fatal(err)
	}
	findings, err := charts.CheckOrder(apps)
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

func TestExternalSecretInLaterWaveFails(t *testing.T) {
	f := orderFindings(t, "externalsecret-later-wave")
	if len(f) != 1 || !strings.Contains(f[0], "ExternalSecret") || !strings.Contains(f[0], "keycloak") {
		t.Fatalf("findings %v: want one naming the ExternalSecret and namespace keycloak", f)
	}
}

func TestObjectBeforeItsNamespaceFails(t *testing.T) {
	f := orderFindings(t, "before-namespace")
	if len(f) != 1 || !strings.Contains(f[0], "rook-ceph") {
		t.Fatalf("findings %v: want one naming namespace rook-ceph", f)
	}
}

func TestUnknownNamespaceFails(t *testing.T) {
	f := orderFindings(t, "unknown-namespace")
	if len(f) != 1 || !strings.Contains(f[0], "nowhere") {
		t.Fatalf("findings %v: want one naming namespace nowhere", f)
	}
}

func derived(t *testing.T) []charts.Rule {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(testdata, "clusterrole", "rendered.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	objs, err := charts.ParseObjects(data)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := charts.DeriveRules(objs)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func clusterRole(t *testing.T, name string) []charts.Rule {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(testdata, "clusterrole", name))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := charts.ParseClusterRole(data)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func TestDeriveRules(t *testing.T) {
	got := derived(t)
	for _, want := range []charts.Rule{
		{APIGroup: "", Resource: "namespaces"},
		{APIGroup: "", Resource: "configmaps"},
		{APIGroup: "networking.k8s.io", Resource: "networkpolicies"},
		{APIGroup: "apps", Resource: "deployments"},
		{APIGroup: "external-secrets.io", Resource: "externalsecrets"},
		{APIGroup: "policies.kyverno.io", Resource: "generatingpolicies"},
	} {
		if !slices.Contains(got, want) {
			t.Errorf("derived rules %v lack %v", got, want)
		}
	}
	if len(got) != 6 {
		t.Errorf("derived rules: got %d, want 6 (no duplicates)", len(got))
	}
}

func TestClusterRoleMatches(t *testing.T) {
	f, err := charts.CompareRules(derived(t), clusterRole(t, "match.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 0 {
		t.Fatalf("unexpected findings: %v", f)
	}
}

func TestClusterRoleMissingRuleFails(t *testing.T) {
	f, err := charts.CompareRules(derived(t), clusterRole(t, "missing.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 1 || !strings.Contains(f[0], "externalsecrets") {
		t.Fatalf("findings %v: want one naming externalsecrets", f)
	}
}

func TestClusterRoleExtraRuleFails(t *testing.T) {
	f, err := charts.CompareRules(derived(t), clusterRole(t, "extra.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 1 || !strings.Contains(f[0], "secrets") {
		t.Fatalf("findings %v: want one naming secrets", f)
	}
}

func TestRegisteredRunFailsOnEmptyRepository(t *testing.T) {
	c, ok := checks.Default.Lookup(charts.Name)
	if !ok {
		t.Fatal("ci.charts is not registered")
	}
	r := checks.Execute(context.Background(), c, &checks.Env{RepoRoot: t.TempDir()})
	if r.Verdict != checks.Fail || !slices.ContainsFunc(r.Observations, func(o string) bool { return strings.Contains(o, "charts/officina-sdv") }) {
		t.Fatalf("verdict %s, observations %v: want fail naming the missing charts", r.Verdict, r.Observations)
	}
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

// valuesRenderer renders an Application's chart with its own values
// differently from the chart alone, and records the values files.
type valuesRenderer struct {
	*fakeRenderer
	withValues map[string]string
	files      [][]string
}

func (v *valuesRenderer) RenderWith(_ context.Context, dir string, files []string) ([]byte, error) {
	v.files = append(v.files, files)
	return []byte(v.withValues[v.rel(dir)]), nil
}

const rootWithValuesAndMarker = rootManifests + `---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: handshake-storage
  namespace: argocd
  annotations:
    argocd.argoproj.io/sync-wave: "2"
spec:
  source:
    path: charts/platform/handshake
    helm:
      valuesObject:
        components:
          storage: true
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: api
  namespace: argocd
  annotations:
    argocd.argoproj.io/sync-wave: "6"
spec:
  source:
    path: charts/officina-sdv/wave-marker
`

const handshakeStorageManifests = `apiVersion: v1
kind: ServiceAccount
metadata:
  name: officina-handshake
  namespace: officina-handshake
`

// An Application's chart is rendered with the Application's values over
// the lab values, and the ClusterRole is compared with what that renders; a
// wave marker has no chart and no objects.
func TestApplicationsRenderWithTheirValues(t *testing.T) {
	root := repo(t, wantCharts, goodClusterRole)
	r := renderer(root)
	r.rendered["charts/officina-sdv"] = rootWithValuesAndMarker
	vr := &valuesRenderer{fakeRenderer: r, withValues: map[string]string{"charts/platform/handshake": handshakeStorageManifests}}
	opt := charts.Options{RepoRoot: root, ValuesFile: filepath.Join(root, "lab-values.yaml"), Renderer: vr, Validator: fakeValidator{}}
	rep, err := charts.Check(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	// The ServiceAccount renders only with the Application's values; it is
	// in namespace officina-handshake, which no wave of this fixture creates.
	if rep.Verdict != checks.Fail || !observationsContain(rep, "serviceaccounts") || !observationsContain(rep, "officina-handshake") {
		t.Fatalf("verdict %s, observations %v", rep.Verdict, rep.Observations)
	}
	if observationsContain(rep, "wave-marker") {
		t.Errorf("the wave marker was taken for a chart: %v", rep.Observations)
	}
	if len(vr.files) != 1 || len(vr.files[0]) != 2 || vr.files[0][0] != opt.ValuesFile {
		t.Fatalf("values files %v", vr.files)
	}
	if _, err := os.Stat(vr.files[0][1]); !os.IsNotExist(err) {
		t.Errorf("the Application's values file was left behind: %v", err)
	}
	if rep.Details["applications"] != 4 {
		t.Errorf("applications %v", rep.Details["applications"])
	}
}

// Helm test hooks are never applied by Argo CD, so they neither need a
// namespace nor count for the controller's ClusterRole.
func TestHelmTestHooksAreIgnored(t *testing.T) {
	objs, err := charts.ParseObjects([]byte(`apiVersion: v1
kind: Pod
metadata:
  name: chart-test
  namespace: nowhere
  annotations:
    helm.sh/hook: test
---
apiVersion: v1
kind: Pod
metadata:
  name: other-test
  annotations:
    helm.sh/hook: pre-install, test-success
---
apiVersion: batch/v1
kind: Job
metadata:
  name: migration
  annotations:
    helm.sh/hook: post-upgrade
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 1 || objs[0].Kind != "Job" {
		t.Errorf("objects %v", objs)
	}
}

func TestApplicationValuesRenderFailure(t *testing.T) {
	root := repo(t, wantCharts, goodClusterRole)
	r := renderer(root)
	r.rendered["charts/officina-sdv"] = rootWithValuesAndMarker
	vr := &valuesRenderer{fakeRenderer: r, withValues: map[string]string{"charts/platform/handshake": "kind: [unclosed"}}
	rep, err := charts.Check(context.Background(), charts.Options{RepoRoot: root, Renderer: vr, Validator: fakeValidator{}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observationsContain(rep, "Application handshake-storage") {
		t.Fatalf("verdict %s, observations %v", rep.Verdict, rep.Observations)
	}
}

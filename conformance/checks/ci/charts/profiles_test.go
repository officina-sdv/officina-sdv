// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/profiles"
	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/charts"
)

const (
	profileFixtures = testdata + "/profiles"
	repoRoot        = "../../../.."
	profilesPath    = "charts/officina-sdv/profiles"
)

var profileSetNames = []string{"small-conformance", "minimum", "minimum-conformance", "reference", "reference-conformance"}

func profileRolePath(p string) string {
	return "bootloader/tofu/stage3-foundation/values/argocd-clusterrole-profile-" + p + ".yaml"
}

func TestDefaultValueSetsAreTheProfileSets(t *testing.T) {
	sets := charts.DefaultValueSets("/repo")
	var names []string
	for _, s := range sets {
		names = append(names, s.Name)
	}
	if !slices.Equal(names, profileSetNames) {
		t.Fatalf("value sets %v, want %v (small only with conformance)", names, profileSetNames)
	}
	lab := filepath.Join("/repo", filepath.FromSlash(charts.DefaultValuesFile))
	conf := filepath.Join("/repo", filepath.FromSlash(charts.ConformanceValuesFile))
	for _, s := range sets {
		profile, withConf := strings.CutSuffix(s.Name, "-conformance")
		if s.Profile != profile {
			t.Errorf("%s: profile %q, want %q", s.Name, s.Profile, profile)
		}
		wantFiles := []string{lab}
		wantRoles := []string{clusterRolePath}
		if withConf {
			wantFiles = append(wantFiles, conf)
			wantRoles = append(wantRoles, conformanceClusterRolePath)
		}
		wantRoles = append(wantRoles, profileRolePath(profile))
		if !slices.Equal(s.ValuesFiles, wantFiles) || !slices.Equal(s.ClusterRoleFiles, wantRoles) {
			t.Errorf("%s: values %v roles %v, want %v and %v", s.Name, s.ValuesFiles, s.ClusterRoleFiles, wantFiles, wantRoles)
		}
	}
}

const objectStoreChart = "charts/platform/object-store"

// baseObjectStore is what the object-store chart renders with the values of
// every value set unless a case says otherwise: the profile invariants hold.
const baseObjectStore = `apiVersion: ceph.rook.io/v1
kind: CephCluster
metadata:
  name: rook-ceph
  namespace: rook-ceph
spec:
  mon:
    count: 3
  storage:
    useAllNodes: true
    devicePathFilter: "^/dev/disk/by-partlabel/officina-ceph$"
---
apiVersion: ceph.rook.io/v1
kind: CephObjectStore
metadata:
  name: officina
  namespace: rook-ceph
spec:
  metadataPool:
    replicated: {size: 3}
  dataPool:
    replicated: {size: 3}
`

const cephRules = `  - apiGroups: [ceph.rook.io]
    resources: [cephclusters]
    verbs: [get, list, watch, create, update, patch, delete]
  - apiGroups: [ceph.rook.io]
    resources: [cephobjectstores]
    verbs: [get, list, watch, create, update, patch, delete]
`

const emptyClusterRole = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: officina-argocd-controller
rules: []
`

// profileRenderer renders the object-store chart from a case's rendered.yaml
// when the small profile's values are among the files, and records the
// profile values each rendering received.
type profileRenderer struct {
	*setRenderer
	smallRendered string
	profileValues map[string]map[string]any
}

func (p *profileRenderer) RenderWith(ctx context.Context, dir string, files []string) ([]byte, error) {
	for _, f := range files {
		base := filepath.Base(f)
		if base == filepath.Base(charts.ConformanceValuesFile) && p.rel(dir) == "charts/platform/conformance" {
			return []byte(conformanceEnabledManifests), nil
		}
		if !strings.HasPrefix(base, "profile-") {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var v map[string]any
		if err := yaml.Unmarshal(data, &v); err != nil {
			return nil, err
		}
		if p.rel(dir) == "charts/officina-sdv" {
			p.profileValues[base] = v
		} else {
			p.profileValues[p.rel(dir)+"/"+base] = v
		}
		if base == "profile-small.yaml" && p.smallRendered != "" && p.rel(dir) == objectStoreChart {
			return []byte(p.smallRendered), nil
		}
	}
	return p.setRenderer.RenderWith(ctx, dir, files)
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// profileRepo builds a repository with the charts, the ClusterRole files of
// every value set, the lab values, the values files that hold the component
// defaults, and the profile directory of one fixture case.
func profileRepo(t *testing.T, fixtureCase string) (string, *profileRenderer, charts.Options) {
	t.Helper()
	root := repo(t, wantCharts, goodClusterRole+cephRules)
	writeFile(t, root, conformanceClusterRolePath, conformanceClusterRole)
	for _, p := range []string{"small", "minimum", "reference"} {
		writeFile(t, root, profileRolePath(p), emptyClusterRole)
	}
	copyFile(t, filepath.Join(testdata, "lab-values.yaml"), filepath.Join(root, filepath.FromSlash(charts.DefaultValuesFile)))
	copyFile(t, filepath.Join(testdata, "lab-values-conformance.yaml"), filepath.Join(root, filepath.FromSlash(charts.ConformanceValuesFile)))
	for _, f := range []string{"charts/officina-sdv/values.yaml", "charts/platform/object-store/values.yaml",
		"bootloader/tofu/stage3-foundation/values/openbao.yaml"} {
		copyFile(t, filepath.Join(repoRoot, filepath.FromSlash(f)), filepath.Join(root, filepath.FromSlash(f)))
	}
	entries, err := os.ReadDir(filepath.Join(profileFixtures, fixtureCase))
	if err != nil {
		t.Fatal(err)
	}
	pr := &profileRenderer{profileValues: map[string]map[string]any{}}
	for _, e := range entries {
		src := filepath.Join(profileFixtures, fixtureCase, e.Name())
		if e.Name() == "rendered.yaml" {
			data, _ := os.ReadFile(src)
			pr.smallRendered = string(data)
			continue
		}
		copyFile(t, src, filepath.Join(root, profilesPath, e.Name()))
	}
	r := renderer(root)
	r.rendered["charts/officina-sdv"] = rootWithConformance + `---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: object-store
  namespace: argocd
  annotations:
    argocd.argoproj.io/sync-wave: "2"
spec:
  source:
    path: charts/platform/object-store
`
	r.rendered[objectStoreChart] = baseObjectStore
	r.rendered["charts/platform/namespaces"] = namespacesManifests + "---\napiVersion: v1\nkind: Namespace\nmetadata:\n  name: rook-ceph\n"
	pr.setRenderer = &setRenderer{fakeRenderer: r, enabled: map[string]string{"charts/platform/conformance": conformanceEnabledManifests}}
	opt := charts.Options{RepoRoot: root, Renderer: pr, Validator: fakeValidator{}, ValueSets: charts.DefaultValueSets(root)}
	return root, pr, opt
}

func TestValidProfilesPassWithEveryValueSet(t *testing.T) {
	root, pr, opt := profileRepo(t, "base")
	rep, err := charts.Check(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if got, _ := rep.Details["valueSets"].([]string); !slices.Equal(got, profileSetNames) {
		t.Errorf("details valueSets %v", rep.Details["valueSets"])
	}
	// The value sets carry the profile values that the deployer's merge
	// function computes: the small overlay, and nothing for minimum.
	small, err := profiles.LoadProfile(filepath.Join(root, profilesPath), "small")
	if err != nil {
		t.Fatal(err)
	}
	got := pr.profileValues["profile-small.yaml"]
	if !reflect.DeepEqual(got["components"], small.Components) {
		t.Errorf("small value set components %v, want %v", got["components"], small.Components)
	}
	if m := pr.profileValues["profile-minimum.yaml"]; len(m["components"].(map[string]any)) != 0 {
		t.Errorf("minimum value set components %v, want none", m)
	}
	// A platform chart receives its own component values only, as its
	// Application carries them; no other chart sees the profile's
	// components map.
	if got := pr.profileValues[objectStoreChart+"/profile-small.yaml"]; !reflect.DeepEqual(got, small.Components["object-store"]) {
		t.Errorf("object-store chart profile values %v, want %v", got, small.Components["object-store"])
	}
	for key, v := range pr.profileValues {
		if strings.Contains(key, "/") && v["components"] != nil {
			t.Errorf("%s: the profile's components map reached a chart other than the root chart: %v", key, v)
		}
	}
}

func TestProfileCasesFail(t *testing.T) {
	var exp struct {
		Cases map[string]struct {
			Reason   string `json:"reason"`
			ValueSet string `json:"valueSet"`
		} `json:"cases"`
	}
	data, err := os.ReadFile(filepath.Join(profileFixtures, "expected.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &exp); err != nil {
		t.Fatal(err)
	}
	if len(exp.Cases) != 8 {
		t.Fatalf("%d cases, want 8", len(exp.Cases))
	}
	for name, c := range exp.Cases {
		t.Run(name, func(t *testing.T) {
			_, _, opt := profileRepo(t, name)
			rep, err := charts.Check(context.Background(), opt)
			if err != nil {
				t.Fatal(err)
			}
			if rep.Verdict != checks.Fail {
				t.Fatalf("verdict %s, want fail", rep.Verdict)
			}
			found := slices.ContainsFunc(rep.Observations, func(o string) bool {
				return strings.Contains(o, c.Reason) && (c.ValueSet == "" || strings.Contains(o, "value set "+c.ValueSet+":"))
			})
			if !found {
				t.Errorf("observations %v: want one containing %q (value set %q)", rep.Observations, c.Reason, c.ValueSet)
			}
		})
	}
}

// The profile files of the repository: every profile has its file, minimum
// is empty, every value differs from its default and has one.
func TestRepositoryProfiles(t *testing.T) {
	if findings := charts.CheckProfiles(repoRoot); len(findings) != 0 {
		t.Errorf("profile findings: %v", findings)
	}
	for _, p := range []string{"small", "minimum", "reference"} {
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(profileRolePath(p))))
		if err != nil {
			t.Fatal(err)
		}
		rules, err := charts.ParseClusterRole(data)
		if err != nil || len(rules) != 0 {
			t.Errorf("%s: rules %v (%v), want an empty rule list: profiles change values only", profileRolePath(p), rules, err)
		}
	}
}

// No template branches on a profile name; templates read values only.
func TestNoTemplateNamesAProfile(t *testing.T) {
	findings, err := charts.ProfileNameFindings(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("templates naming a profile: %v", findings)
	}
	root := t.TempDir()
	writeFile(t, root, "charts/platform/x/templates/a.yaml", "{{- if eq .Values.profile \"small\" }}\n")
	writeFile(t, root, "bootloader/tofu/stage3-foundation/x.tf", "locals { big = var.profile == \"reference\" }\n")
	writeFile(t, root, profilesPath+"/small.yaml", "preflight: {cores: 8}\n")
	writeFile(t, root, profileRolePath("small"), emptyClusterRole)
	findings, err = charts.ProfileNameFindings(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 || !strings.Contains(strings.Join(findings, " "), "charts/platform/x/templates/a.yaml") ||
		!strings.Contains(strings.Join(findings, " "), "bootloader/tofu/stage3-foundation/x.tf") {
		t.Errorf("findings %v, want the template and the module, not the profile files", findings)
	}
}

// The invariants of every profile, read from what a value set renders.
func TestProfileInvariants(t *testing.T) {
	if f := charts.ProfileInvariants([]byte(baseObjectStore)); len(f) != 0 {
		t.Errorf("valid rendering: %v", f)
	}
	for name, want := range map[string]string{"profile-one-mon": "three Ceph monitors", "profile-two-osds": "three OSDs"} {
		data, err := os.ReadFile(filepath.Join(profileFixtures, name, "rendered.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		f := charts.ProfileInvariants(data)
		if !slices.ContainsFunc(f, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("%s: findings %v, want %q", name, f, want)
		}
	}
	data, _ := os.ReadFile(filepath.Join(profileFixtures, "profile-two-osds", "rendered.yaml"))
	if f := charts.ProfileInvariants(data); !slices.ContainsFunc(f, func(s string) bool { return strings.Contains(s, "pools of size 3") }) {
		t.Errorf("findings %v, want the pool size", f)
	}
}

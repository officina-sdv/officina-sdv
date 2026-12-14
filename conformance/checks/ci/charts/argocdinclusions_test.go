// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/charts"
)

const repoRootDir = "../../../.."

// readRuleFile returns group/resource -> verbs of one controller ClusterRole
// file.
func readRuleFile(t *testing.T, name string) map[string][]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRootDir, "bootloader/tofu/stage3-foundation/values", name))
	if err != nil {
		t.Fatal(err)
	}
	var cr struct {
		Rules []struct {
			APIGroups []string `yaml:"apiGroups"`
			Resources []string `yaml:"resources"`
			Verbs     []string `yaml:"verbs"`
		} `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &cr); err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, r := range cr.Rules {
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				v := slices.Clone(r.Verbs)
				sort.Strings(v)
				out[g+"/"+res] = v
			}
		}
	}
	return out
}

type inclusion struct {
	APIGroups []string `yaml:"apiGroups"`
	Kinds     []string `yaml:"kinds"`
	Resources []string `yaml:"resources"`
}

// generatedSections reads the committed watch list.
func generatedSections(t *testing.T) map[string][]inclusion {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRootDir, filepath.FromSlash(charts.ArgoCDInclusionsPath)))
	if err != nil {
		t.Fatal(err)
	}
	var s map[string][]inclusion
	if err := yaml.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// The watch list of Argo CD's controller is generated from the
// controller's ClusterRole files; the committed file must be current.
func TestArgoCDInclusionsAreCurrent(t *testing.T) {
	want, err := charts.ArgoCDInclusions(repoRootDir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(repoRootDir, filepath.FromSlash(charts.ArgoCDInclusionsPath)))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("%s is not current; run make argocd-inclusions", charts.ArgoCDInclusionsPath)
	}
	findings, err := charts.ArgoCDInclusionsFindings(repoRootDir)
	if err != nil || len(findings) != 0 {
		t.Errorf("findings %v %v, want none", findings, err)
	}
}

// The read-only rules are the kinds Argo CD needs for health (Pods,
// ReplicaSets, EndpointSlices, Events) and its own Applications and
// AppProjects at cluster scope, with get, list and watch only.
func TestArgoCDReadRulesAreOnlyHealthAndApplications(t *testing.T) {
	got := readRuleFile(t, "argocd-clusterrole-read.yaml")
	want := []string{"/events", "/pods", "apps/replicasets", "argoproj.io/applications", "argoproj.io/appprojects", "discovery.k8s.io/endpointslices"}
	keys := make([]string, 0, len(got))
	for k, verbs := range got {
		keys = append(keys, k)
		if !slices.Equal(verbs, []string{"get", "list", "watch"}) {
			t.Errorf("%s: verbs %v, want get, list, watch only", k, verbs)
		}
	}
	sort.Strings(keys)
	if !slices.Equal(keys, want) {
		t.Errorf("read rules %v, want %v", keys, want)
	}
}

// No kind is granted cluster-wide beyond the generated watch list: every
// group/resource of each controller ClusterRole file is in that file's
// section of the watch list, and the other way round, so neither can grow
// alone.
func TestNoClusterWideGrantBeyondTheWatchList(t *testing.T) {
	sections := generatedSections(t)
	files := map[string]string{
		"base":              "argocd-clusterrole.yaml",
		"conformance":       "argocd-clusterrole-conformance.yaml",
		"readiness":         "argocd-clusterrole-readiness.yaml",
		"profile-minimum":   "argocd-clusterrole-profile-minimum.yaml",
		"profile-reference": "argocd-clusterrole-profile-reference.yaml",
		"profile-small":     "argocd-clusterrole-profile-small.yaml",
		"read":              "argocd-clusterrole-read.yaml",
	}
	var names []string
	for k := range sections {
		names = append(names, k)
	}
	sort.Strings(names)
	var wantNames []string
	for k := range files {
		wantNames = append(wantNames, k)
	}
	sort.Strings(wantNames)
	if !slices.Equal(names, wantNames) {
		t.Fatalf("watch list sections %v, want %v", names, wantNames)
	}
	for section, file := range files {
		granted := readRuleFile(t, file)
		listed := map[string]bool{}
		for _, inc := range sections[section] {
			if len(inc.Kinds) != len(inc.Resources) || len(inc.Kinds) == 0 {
				t.Errorf("%s: entry %+v, want one kind per resource", section, inc)
			}
			for _, g := range inc.APIGroups {
				for _, r := range inc.Resources {
					listed[g+"/"+r] = true
				}
			}
		}
		for k := range granted {
			if !listed[k] {
				t.Errorf("%s grants %s, which the watch list does not hold", file, k)
			}
		}
		for k := range listed {
			if _, ok := granted[k]; !ok {
				t.Errorf("the watch list holds %s, which %s does not grant", k, file)
			}
		}
	}
}

// Stage 3 builds the controller's rules and its watch list from the same
// files: the read rules always, the conformance ones only on test labs, the
// profile's own; Argo CD reads the watch list from argocd-cm.
func TestStage3BuildsTheWatchListFromTheSameFiles(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRootDir, "bootloader/tofu/stage3-foundation/argocd.tf"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, want := range []string{
		`values/argocd-clusterrole-read.yaml`,
		`values/argocd-resource-inclusions.yaml`,
		`"resource.inclusions"`,
		`local.argocd_inclusions.read`,
		`var.conformance_enabled ? local.argocd_inclusions.conformance : []`,
		`local.argocd_inclusions["profile-${var.profile}"]`,
		`local.argocd_read_rules`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("argocd.tf lacks %s", want)
		}
	}
}

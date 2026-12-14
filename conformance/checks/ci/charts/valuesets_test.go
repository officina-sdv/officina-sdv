// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/loader"
	"helm.sh/helm/v4/pkg/engine"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/charts"
)

const conformanceClusterRolePath = "bootloader/tofu/stage3-foundation/values/argocd-clusterrole-conformance.yaml"

// setRenderer renders every chart with the files of a value set: the
// conformance rendering when one of the files is conformance.yaml.
type setRenderer struct {
	*fakeRenderer
	enabled map[string]string
	files   [][]string
}

func (s *setRenderer) RenderWith(_ context.Context, dir string, files []string) ([]byte, error) {
	s.files = append(s.files, files)
	for _, f := range files {
		if filepath.Base(f) == "conformance.yaml" {
			if m, ok := s.enabled[s.rel(dir)]; ok {
				return []byte(m), nil
			}
		}
	}
	return []byte(s.rendered[s.rel(dir)]), nil
}

const rootWithConformance = rootManifests + `---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: conformance
  namespace: argocd
  annotations:
    argocd.argoproj.io/sync-wave: "0"
spec:
  source:
    path: charts/platform/conformance
`

const conformanceEnabledManifests = `apiVersion: v1
kind: Namespace
metadata:
  name: officina-conformance
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: officina-conformance-ca
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: officina-gateway-conf-renewal
  namespace: officina-conformance
`

const conformanceClusterRole = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: officina-argocd-controller
rules:
  - apiGroups: [cert-manager.io]
    resources: [clusterissuers]
    verbs: [get, list, watch, create, update, patch, delete]
  - apiGroups: [gateway.networking.k8s.io]
    resources: [referencegrants]
    verbs: [get, list, watch, create, update, patch, delete]
`

const baseWithClusterIssuers = goodClusterRole + `  - apiGroups: [cert-manager.io]
    resources: [clusterissuers]
    verbs: [get, list, watch, create, update, patch, delete]
`

func writeFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// valueSetRepo builds a repository with both ClusterRole files and the two
// value sets of a test lab and a lab without conformance.
func valueSetRepo(t *testing.T, base, conformance string) (string, *setRenderer, charts.Options) {
	t.Helper()
	root := repo(t, wantCharts, base)
	if conformance != "" {
		writeFile(t, root, conformanceClusterRolePath, conformance)
	}
	disabled := writeFile(t, root, "disabled.yaml", "conformance: {enabled: false}\n")
	enabled := writeFile(t, root, "conformance.yaml", "conformance: {enabled: true}\n")
	r := renderer(root)
	r.rendered["charts/officina-sdv"] = rootWithConformance
	sr := &setRenderer{fakeRenderer: r, enabled: map[string]string{"charts/platform/conformance": conformanceEnabledManifests}}
	opt := charts.Options{
		RepoRoot: root, Renderer: sr, Validator: fakeValidator{},
		ValueSets: []charts.ValueSet{
			{Name: "conformance-disabled", ValuesFiles: []string{disabled}, ClusterRoleFiles: []string{clusterRolePath}},
			{Name: "conformance-enabled", ValuesFiles: []string{disabled, enabled}, ClusterRoleFiles: []string{clusterRolePath, conformanceClusterRolePath}},
		},
	}
	return root, sr, opt
}

// The value sets themselves are tested in profiles_test.go
// (TestDefaultValueSetsAreTheProfileSets).
func TestDefaultValueSets(t *testing.T) {
	// The lab values are those of a lab without conformance; the
	// conformance file only enables it.
	read := func(name string) map[string]any {
		data, err := os.ReadFile(filepath.Join(testdata, name))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := yaml.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if c, _ := read("lab-values.yaml")["conformance"].(map[string]any); c["enabled"] != false {
		t.Errorf("lab-values.yaml conformance %v, want enabled: false", c)
	}
	cv := read("lab-values-conformance.yaml")
	if c, _ := cv["conformance"].(map[string]any); c["enabled"] != true || len(cv) != 1 {
		t.Errorf("lab-values-conformance.yaml %v, want only conformance.enabled: true", cv)
	}
}

func TestBothValueSetsPass(t *testing.T) {
	_, sr, opt := valueSetRepo(t, goodClusterRole, conformanceClusterRole)
	rep, err := charts.Check(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if got, _ := rep.Details["valueSets"].([]string); !slices.Equal(got, []string{"conformance-disabled", "conformance-enabled"}) {
		t.Errorf("details valueSets %v", rep.Details["valueSets"])
	}
	// Every chart is rendered once per value set.
	conf := 0
	for _, f := range sr.files {
		if slices.ContainsFunc(f, func(s string) bool { return filepath.Base(s) == "conformance.yaml" }) {
			conf++
		}
	}
	if conf < len(wantCharts) || len(sr.files)-conf < len(wantCharts) {
		t.Errorf("renderings: %d with conformance, %d without, want at least %d each", conf, len(sr.files)-conf, len(wantCharts))
	}
}

// Rights that only a test lab needs must not be granted on every lab.
func TestBaseRuleOnlyTheConformanceSetRendersFails(t *testing.T) {
	_, _, opt := valueSetRepo(t, baseWithClusterIssuers, conformanceClusterRole)
	rep, err := charts.Check(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s, want fail", rep.Verdict)
	}
	found := slices.ContainsFunc(rep.Observations, func(o string) bool {
		return strings.Contains(o, "clusterissuers.cert-manager.io") && strings.Contains(o, "conformance-disabled") &&
			strings.Contains(o, "conformance-enabled")
	})
	if !found {
		t.Errorf("observations %v: want one naming clusterissuers and both value sets", rep.Observations)
	}
}

func TestConformanceRuleMissingFails(t *testing.T) {
	onlyIssuers := strings.Split(conformanceClusterRole, "  - apiGroups: [gateway.networking.k8s.io]")[0]
	_, _, opt := valueSetRepo(t, goodClusterRole, onlyIssuers)
	rep, err := charts.Check(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	found := slices.ContainsFunc(rep.Observations, func(o string) bool {
		return strings.Contains(o, "referencegrants.gateway.networking.k8s.io") && strings.Contains(o, "conformance-enabled")
	})
	if rep.Verdict != checks.Fail || !found {
		t.Fatalf("verdict %s, observations %v: want fail naming referencegrants for conformance-enabled", rep.Verdict, rep.Observations)
	}
}

func TestMissingConformanceClusterRoleFileFails(t *testing.T) {
	_, _, opt := valueSetRepo(t, goodClusterRole, "")
	rep, err := charts.Check(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !observationsContain(rep, "argocd-clusterrole-conformance.yaml") {
		t.Fatalf("verdict %s, observations %v: want fail naming the missing file", rep.Verdict, rep.Observations)
	}
}

// renderConformanceChart renders the repository's conformance chart.
func renderConformanceChart(t *testing.T, enabled bool) []map[string]any {
	t.Helper()
	ch, err := loader.Load("../../../../charts/platform/conformance")
	if err != nil {
		t.Fatal(err)
	}
	vals := withRootGlobals("charts/platform/conformance", map[string]any{"conformance": map[string]any{"enabled": enabled}})
	rv, err := util.ToRenderValues(ch, vals, common.ReleaseOptions{Name: "conformance", Namespace: "argocd", IsInstall: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := engine.Render(ch, rv)
	if err != nil {
		t.Fatal(err)
	}
	var docs []map[string]any
	for _, m := range out {
		dec := yaml.NewDecoder(strings.NewReader(m))
		for {
			var d map[string]any
			if err := dec.Decode(&d); err != nil {
				break
			}
			if d != nil {
				docs = append(docs, d)
			}
		}
	}
	return docs
}

// The conformance chart lets the shared gateway serve the renewal
// scenario's certificate, and only on test labs.
func TestConformanceChartGrantsTheRenewalCertificate(t *testing.T) {
	if docs := renderConformanceChart(t, false); len(docs) != 0 {
		t.Errorf("conformance disabled renders %d objects, want none", len(docs))
	}
	var grant map[string]any
	for _, d := range renderConformanceChart(t, true) {
		if d["kind"] == "ReferenceGrant" {
			if grant != nil {
				t.Fatal("more than one ReferenceGrant")
			}
			grant = d
		}
	}
	if grant == nil {
		t.Fatal("no ReferenceGrant with conformance enabled")
	}
	md, _ := grant["metadata"].(map[string]any)
	if grant["apiVersion"] != "gateway.networking.k8s.io/v1beta1" || md["name"] != "officina-gateway-conf-renewal" || md["namespace"] != "officina-conformance" {
		t.Errorf("ReferenceGrant %v %v", grant["apiVersion"], md)
	}
	spec, _ := grant["spec"].(map[string]any)
	from, _ := spec["from"].([]any)
	to, _ := spec["to"].([]any)
	if len(from) != 1 || len(to) != 1 {
		t.Fatalf("ReferenceGrant spec %v", spec)
	}
	f, _ := from[0].(map[string]any)
	if f["group"] != "gateway.networking.k8s.io" || f["kind"] != "Gateway" || f["namespace"] != "officina-gateway" {
		t.Errorf("ReferenceGrant from %v, want Gateways in officina-gateway", f)
	}
	g, _ := to[0].(map[string]any)
	if g["group"] != "" || g["kind"] != "Secret" || g["name"] != "conf-renewal-tls" {
		t.Errorf("ReferenceGrant to %v, want only the Secret conf-renewal-tls", g)
	}
}

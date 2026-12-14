// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/bootloader/profiles"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/charts"
)

// smallRows are the component values of the small profile that differ from
// the defaults: components.<chart or module>.<values path> and the value.
// Rows whose small value equals the default (three CloudNativePG instances,
// three OpenBao members, two audit collectors with their 64 MiB request, one
// replica per Argo CD component, the Kyverno controllers) are not written.
var smallRows = []struct{ path, want string }{
	// Ceph: one manager and one object gateway, smaller daemons, and a
	// smaller OSD memory target (1.5 GiB).
	{"object-store.ceph.mgrs", "1"},
	{"object-store.ceph.resources.mon.requests.cpu", "100m"},
	{"object-store.ceph.resources.mon.requests.memory", "512Mi"},
	{"object-store.ceph.resources.mon.limits.memory", "1Gi"},
	{"object-store.ceph.resources.mgr.requests.memory", "512Mi"},
	{"object-store.ceph.resources.osd.requests.cpu", "500m"},
	{"object-store.ceph.resources.osd.requests.memory", "2Gi"},
	{"object-store.ceph.resources.osd.limits.memory", "3Gi"},
	{"object-store.ceph.osdMemoryTargetBytes", "1610612736"},
	{"object-store.objectStore.gatewayInstances", "1"},
	{"object-store.objectStore.gatewayResources.requests.memory", "512Mi"},
	{"object-store.objectStore.gatewayResources.limits.memory", "1Gi"},
	// Harbor: Trivy keeps its 512 MiB request; the other components request
	// 64 to 256 MiB.
	{"harbor.core.resources.requests.memory", "256Mi"},
	{"harbor.jobservice.resources.requests.memory", "128Mi"},
	{"harbor.portal.resources.requests.memory", "64Mi"},
	{"harbor.registry.registry.resources.requests.memory", "256Mi"},
	{"harbor.registry.controller.resources.requests.memory", "64Mi"},
	{"harbor.database.internal.resources.requests.memory", "256Mi"},
	{"harbor.redis.internal.resources.requests.memory", "64Mi"},
	// CloudNativePG: three instances of 256 MiB with 64 MB shared buffers.
	{"databases.keycloakDB.resources.requests.memory", "256Mi"},
	{"databases.keycloakDB.parameters.shared_buffers", "64MB"},
	// Keycloak: two replicas of 768 MiB.
	{"identity.keycloak.resources.requests.memory", "768Mi"},
	{"identity.keycloak.resources.limits.memory", "768Mi"},
	// OpenBao: three members of 256 MiB, audit volumes of 5 GiB.
	{"openbao.server.resources.requests.memory", "256Mi"},
	{"openbao.server.auditStorage.size", "5Gi"},
	// Argo CD: about 1 GiB over its components.
	{"argocd.controller.resources.requests.memory", "512Mi"},
	{"argocd.repoServer.resources.requests.memory", "256Mi"},
	{"argocd.server.resources.requests.memory", "128Mi"},
	{"argocd.redis.resources.requests.memory", "64Mi"},
	// Smaller requests elsewhere: Kueue is the only one of those components
	// that requests resources by default.
	{"workflows.kueue.controllerManager.manager.resources.requests.cpu", "100m"},
	{"workflows.kueue.controllerManager.manager.resources.requests.memory", "128Mi"},
}

func scalar(v any) string {
	if f, ok := v.(float64); ok && f == float64(int64(f)) {
		return fmt.Sprint(int64(f))
	}
	return fmt.Sprint(v)
}

func smallProfile(t *testing.T) *profiles.Profile {
	t.Helper()
	p, err := profiles.LoadProfile(filepath.Join(repoRoot, profilesPath), "small")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Every row of the small profile's value table that differs from the
// defaults is in small.yaml.
func TestSmallProfileRows(t *testing.T) {
	p := smallProfile(t)
	for _, r := range smallRows {
		got, ok := lookupPath(p.Components, strings.Split(r.path, "."))
		if !ok {
			t.Errorf("components.%s is not set, want %s", r.path, r.want)
			continue
		}
		if scalar(got) != r.want {
			t.Errorf("components.%s is %v, want %s", r.path, got, r.want)
		}
	}
}

func lookupPath(m map[string]any, path []string) (any, bool) {
	var cur any = m
	for _, k := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = mm[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// componentVals returns a chart's values for a rendering: none for the
// defaults, or the small profile's component values of the chart (decoded
// the way the root application passes them).
func componentVals(t *testing.T, chart string, small bool) map[string]any {
	t.Helper()
	if !small {
		return map[string]any{}
	}
	c, _ := smallProfile(t).Components[chart].(map[string]any)
	data, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := yaml.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The object-store chart renders the Ceph daemons' resources, the OSD memory
// target and the gateway's resources from its values: nothing beyond Ceph's
// own 4 GiB OSD memory target with the defaults, the small values on small.
func TestObjectStoreRendersTheSmallValues(t *testing.T) {
	def := renderChartDocs(t, objectStoreChart, "object-store", "rook-ceph", componentVals(t, "object-store", false))
	cluster := named(def, "CephCluster", "rook-ceph")
	store := named(def, "CephObjectStore", "officina")
	if cluster == nil || store == nil {
		t.Fatal("no CephCluster or CephObjectStore")
	}
	if r := dig(cluster, "spec", "resources"); r != nil {
		t.Errorf("defaults: CephCluster resources %v, want none", r)
	}
	if v := dig(cluster, "spec", "cephConfig", "osd", "osd_memory_target"); v != "4294967296" {
		t.Errorf("defaults: osd_memory_target %v, want Ceph's default 4294967296", v)
	}
	if r := dig(store, "spec", "gateway", "resources"); r != nil {
		t.Errorf("defaults: gateway resources %v, want none", r)
	}

	small := renderChartDocs(t, objectStoreChart, "object-store", "rook-ceph", componentVals(t, "object-store", true))
	cluster = named(small, "CephCluster", "rook-ceph")
	store = named(small, "CephObjectStore", "officina")
	for _, c := range []struct {
		doc  map[string]any
		path []string
		want any
	}{
		{cluster, []string{"spec", "mgr", "count"}, 1},
		{cluster, []string{"spec", "mon", "count"}, 3},
		{cluster, []string{"spec", "resources", "mon", "limits", "memory"}, "1Gi"},
		{cluster, []string{"spec", "resources", "mgr", "requests", "memory"}, "512Mi"},
		{cluster, []string{"spec", "resources", "osd", "limits", "memory"}, "3Gi"},
		{cluster, []string{"spec", "cephConfig", "osd", "osd_memory_target"}, "1610612736"},
		{store, []string{"spec", "gateway", "instances"}, 1},
		{store, []string{"spec", "gateway", "resources", "requests", "memory"}, "512Mi"},
	} {
		if got := dig(c.doc, c.path...); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("small: %s is %v, want %v", strings.Join(c.path, "."), got, c.want)
		}
	}
}

// The Keycloak database renders its resources and PostgreSQL parameters
// from its values; the defaults set neither.
func TestKeycloakDatabaseRendersTheSmallValues(t *testing.T) {
	const chart = "charts/platform/databases"
	def := named(renderChartDocs(t, chart, "databases", "keycloak", componentVals(t, "databases", false)), "Cluster", "keycloak-db")
	if def == nil {
		t.Fatal("no Cluster keycloak-db")
	}
	if r := dig(def, "spec", "resources"); r != nil {
		t.Errorf("defaults: resources %v, want none", r)
	}
	if p := dig(def, "spec", "postgresql"); p != nil {
		t.Errorf("defaults: postgresql %v, want none", p)
	}
	small := named(renderChartDocs(t, chart, "databases", "keycloak", componentVals(t, "databases", true)), "Cluster", "keycloak-db")
	if v := dig(small, "spec", "instances"); fmt.Sprint(v) != "3" {
		t.Errorf("small: instances %v, want 3", v)
	}
	if v := dig(small, "spec", "resources", "requests", "memory"); v != "256Mi" {
		t.Errorf("small: memory request %v, want 256Mi", v)
	}
	if v := dig(small, "spec", "postgresql", "parameters", "shared_buffers"); v != "64MB" {
		t.Errorf("small: shared_buffers %v, want 64MB", v)
	}
}

// Kueue's controller requests less on small; its limits are unchanged.
func TestKueueRendersTheSmallRequests(t *testing.T) {
	const chart = "charts/platform/workflows"
	res := func(small bool) map[string]any {
		docs := renderChartDocs(t, chart, "workflows", "kueue-system", componentVals(t, "workflows", small))
		for _, d := range docsOfKind(docs, "Deployment") {
			md, _ := d["metadata"].(map[string]any)
			if name, _ := md["name"].(string); !strings.HasSuffix(name, "controller-manager") {
				continue
			}
			cs, _ := dig(d, "spec", "template", "spec", "containers").([]any)
			for _, c := range cs {
				cm, _ := c.(map[string]any)
				if cm["name"] == "manager" {
					r, _ := cm["resources"].(map[string]any)
					return r
				}
			}
		}
		t.Fatal("no Kueue controller manager")
		return nil
	}
	if v := dig(res(false), "requests", "memory"); v != "512Mi" {
		t.Errorf("defaults: memory request %v, want 512Mi", v)
	}
	small := res(true)
	if v := dig(small, "requests", "memory"); v != "128Mi" {
		t.Errorf("small: memory request %v, want 128Mi", v)
	}
	if v := dig(small, "limits", "memory"); v != "512Mi" {
		t.Errorf("small: memory limit %v, want 512Mi (unchanged)", v)
	}
}

// An empty mapping in a values file (resources: {}) is the chart's default
// for an object that the upstream chart leaves unset: a profile may set keys
// below it. Below a mapping that holds keys, an unknown key still has no
// default, and a value equal to its default is still refused.
func TestProfileValuesBelowAnEmptyDefault(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"defaults.yaml", "minimum.yaml", "reference.yaml"} {
		copyFile(t, filepath.Join(repoRoot, profilesPath, f), filepath.Join(root, profilesPath, f))
	}
	writeFile(t, root, "charts/platform/x/values.yaml",
		"resources: {}\nlimits:\n  memory: 1Gi\nfrom:\n  upstream:\n    requests: {memory: 512Mi}\n")
	small := func(body string) []string {
		writeFile(t, root, profilesPath+"/small.yaml", "components:\n  x:\n"+body)
		return charts.CheckProfiles(root)
	}
	if f := small("    resources:\n      requests: {cpu: 100m, memory: 128Mi}\n      limits: {memory: 256Mi}\n"); len(f) != 0 {
		t.Errorf("values below an empty default: %v", f)
	}
	f := small("    limits:\n      memroy: 2Gi\n")
	if !slices.ContainsFunc(f, func(s string) bool { return strings.Contains(s, "components.x.limits.memroy has no default") }) {
		t.Errorf("unknown key below a non-empty default: %v", f)
	}
	f = small("    from:\n      upstream:\n        requests: {memory: 512Mi}\n")
	if !slices.ContainsFunc(f, func(s string) bool {
		return strings.Contains(s, "components.x.from.upstream.requests.memory equals the default")
	}) {
		t.Errorf("value equal to its default: %v", f)
	}
	f = small("    resources: 2Gi\n")
	if !slices.ContainsFunc(f, func(s string) bool { return strings.Contains(s, "components.x.resources") }) {
		t.Errorf("a scalar over an empty default mapping: %v", f)
	}
}

// The values files of the stage-3 releases hold the defaults of the paths
// that small.yaml sets, so that a profile value has its single default.
func TestStage3ValuesHoldTheDefaults(t *testing.T) {
	for _, c := range []struct{ file, path string }{
		{"harbor.yaml", "trivy.resources.requests.memory"},
		{"harbor.yaml", "core.resources"},
		{"openbao.yaml", "server.resources"},
		{"argocd.yaml", "controller.resources"},
	} {
		data, err := os.ReadFile(filepath.Join(repoRoot, "bootloader/tofu/stage3-foundation/values", c.file))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := yaml.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		if _, ok := lookupPath(v, strings.Split(c.path, ".")); !ok {
			t.Errorf("%s: %s has no default", c.file, c.path)
		}
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/loader"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/engine"
)

// annotationLimit is the API server's limit on an object's annotations;
// client-side apply stores the whole object in one of them.
const annotationLimit = 262144

// lookupBool finds a dotted key in the first table that has it as a bool.
func lookupBool(path string, tables ...map[string]any) (bool, bool) {
	for _, tbl := range tables {
		var cur any = tbl
		for _, k := range strings.Split(path, ".") {
			m, _ := cur.(map[string]any)
			cur = m[k]
		}
		if b, ok := cur.(bool); ok {
			return b, true
		}
	}
	return false, false
}

// dropDisabled removes the subcharts whose condition is false, as an
// install does; tables are the values given to the chart, most specific
// first, then the chart's own defaults.
func dropDisabled(c *chartv2.Chart, tables ...map[string]any) {
	tables = append(tables, c.Values)
	off := map[string]bool{}
	for _, d := range c.Metadata.Dependencies {
		name := d.Name
		if d.Alias != "" {
			name = d.Alias
		}
		for _, cond := range strings.Split(d.Condition, ",") {
			if cond = strings.TrimSpace(cond); cond == "" {
				continue
			}
			if v, ok := lookupBool(cond, tables...); ok {
				off[name] = !v
				break
			}
		}
	}
	var keep []*chartv2.Chart
	for _, sc := range c.Dependencies() {
		if off[sc.Name()] {
			continue
		}
		var sub []map[string]any
		for _, tbl := range tables {
			if m, ok := tbl[sc.Name()].(map[string]any); ok {
				sub = append(sub, m)
			}
		}
		dropDisabled(sc, sub...)
		keep = append(keep, sc)
	}
	c.SetDependencies(keep...)
}

// installedDocs renders what installing a chart of the repository creates.
func installedDocs(t *testing.T, path, release, namespace string, vals map[string]any) []map[string]any {
	t.Helper()
	vals = withRootGlobals(path, vals)
	ch, err := loader.Load("../../../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := ch.(*chartv2.Chart)
	if !ok {
		t.Fatalf("%s: not a v2 chart", path)
	}
	dropDisabled(c, vals)
	rv, err := util.ToRenderValues(c, vals, common.ReleaseOptions{Name: release, Namespace: namespace, IsInstall: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := engine.Render(c, rv)
	if err != nil {
		t.Fatal(err)
	}
	var docs []map[string]any
	for name, m := range out {
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		docs = append(docs, decodeDocs(t, m)...)
	}
	// Helm installs the crds/ files of the chart and its enabled subcharts
	// before the templates.
	for _, f := range c.CRDObjects() {
		docs = append(docs, decodeDocs(t, string(f.File.Data))...)
	}
	return docs
}

func decodeDocs(t *testing.T, s string) []map[string]any {
	t.Helper()
	var docs []map[string]any
	dec := yaml.NewDecoder(strings.NewReader(s))
	for {
		var d map[string]any
		if err := dec.Decode(&d); err != nil {
			return docs
		}
		if d != nil {
			docs = append(docs, d)
		}
	}
}

// An Application whose chart creates an object too large for the
// last-applied-configuration annotation (the CRDs of Kyverno and
// CloudNativePG) syncs with server-side apply; client-side apply fails on
// it with "metadata.annotations: Too long".
func TestLargeObjectsSyncServerSide(t *testing.T) {
	root := renderRootDocs(t)
	checked := 0
	for _, app := range docsOfKind(root, "Application") {
		path, _ := dig(app, "spec", "source", "path").(string)
		if !strings.HasPrefix(path, "charts/platform/") {
			continue
		}
		name, _ := dig(app, "metadata", "name").(string)
		vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
		ns, _ := dig(app, "spec", "destination", "namespace").(string)
		var large []string
		for _, d := range installedDocs(t, path, name, ns, vals) {
			b, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			if len(b) > annotationLimit {
				large = append(large, d["kind"].(string)+"/"+dig(d, "metadata", "name").(string))
			}
		}
		checked++
		if len(large) == 0 {
			continue
		}
		opts := strs(dig(app, "spec", "syncPolicy", "syncOptions"))
		if !slices.Contains(opts, "ServerSideApply=true") {
			t.Errorf("Application %s creates %v, larger than the %d-byte annotation limit, without ServerSideApply=true (sync options %v)", name, large, annotationLimit, opts)
		}
	}
	if checked < 5 {
		t.Fatalf("only %d platform Applications rendered", checked)
	}
}

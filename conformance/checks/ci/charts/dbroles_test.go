// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/loader"
	"helm.sh/helm/v4/pkg/engine"
)

// testS3Port is the port of the S3 store's Service and of its gateway pods
// in the tests that render a platform chart on its own.
const testS3Port = 8080

// withRootGlobals returns the values of a platform chart with the global
// values the root application passes to every chart, when the values carry
// none: no platform chart has a default for the S3 store's ports.
func withRootGlobals(path string, vals map[string]any) map[string]any {
	if _, ok := vals["global"]; ok || !strings.HasPrefix(path, "charts/platform/") {
		return vals
	}
	out := map[string]any{"global": map[string]any{"objectStore": map[string]any{"port": testS3Port, "gatewayPodPort": testS3Port}}}
	for k, v := range vals {
		out[k] = v
	}
	return out
}

// renderChartDocs renders a chart of the repository with values.
func renderChartDocs(t *testing.T, path, release, namespace string, vals map[string]any) []map[string]any {
	t.Helper()
	vals = withRootGlobals(path, vals)
	ch, err := loader.Load("../../../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	rv, err := util.ToRenderValues(ch, vals, common.ReleaseOptions{Name: release, Namespace: namespace, IsInstall: true}, nil)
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

// renderRootDocs renders the root chart with the test lab's values.
func renderRootDocs(t *testing.T) []map[string]any {
	t.Helper()
	data, err := os.ReadFile("../../../../conformance/testdata/charts/lab-values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var vals map[string]any
	if err := yaml.Unmarshal(data, &vals); err != nil {
		t.Fatal(err)
	}
	return renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", vals)
}

func named(docs []map[string]any, kind, name string) map[string]any {
	for _, d := range docsOfKind(docs, kind) {
		if md, _ := d["metadata"].(map[string]any); md["name"] == name {
			return d
		}
	}
	return nil
}

func dig(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

// The rotation disables the previous database login role in the Cluster
// (NOLOGIN, password removed), which Argo CD must not revert, and removes
// its password from the secret store entry, which the role's ExternalSecret
// must tolerate.
func TestDatabaseRolesSurviveTheRotation(t *testing.T) {
	app := named(renderRootDocs(t), "Application", "databases")
	if app == nil {
		t.Fatal("no Application databases")
	}
	found := false
	ignores, _ := dig(app, "spec", "ignoreDifferences").([]any)
	for _, i := range ignores {
		m, _ := i.(map[string]any)
		if m["group"] == "postgresql.cnpg.io" && m["kind"] == "Cluster" && m["name"] == "keycloak-db" && m["namespace"] == "keycloak" &&
			slices.Equal(strs(m["jsonPointers"]), []string{"/spec/managed/roles"}) {
			found = true
		}
	}
	if !found {
		t.Errorf("Application databases does not ignore the Cluster keycloak-db's /spec/managed/roles: %v", ignores)
	}
	if opts := strs(dig(app, "spec", "syncPolicy", "syncOptions")); !slices.Contains(opts, "RespectIgnoreDifferences=true") {
		t.Errorf("Application databases sync options %v lack RespectIgnoreDifferences=true", opts)
	}

	vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
	docs := renderChartDocs(t, "charts/platform/databases", "databases", "keycloak", vals)
	for _, role := range []string{"keycloak_a", "keycloak_b"} {
		name := "keycloak-db-" + strings.ReplaceAll(role, "_", "-")
		es := named(docs, "ExternalSecret", name)
		if es == nil {
			t.Errorf("no ExternalSecret %s", name)
			continue
		}
		if data, _ := dig(es, "spec", "data").([]any); len(data) != 0 {
			t.Errorf("ExternalSecret %s reads the property %s directly, which fails once the rotation removed it: %v", name, role, data)
		}
		pw, _ := dig(es, "spec", "target", "template", "data", "password").(string)
		if !strings.Contains(pw, `index . "`+role+`"`) {
			t.Errorf("ExternalSecret %s password template %q does not tolerate a missing %s", name, pw, role)
		}
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// rootAppChart is the chart with which the deployer installs the root
// Application.
const rootAppChart = "bootloader/tofu/stage3-foundation/charts/root-app"

// The finalizers Argo CD's application controller sets on an Application
// whose source has pre-delete hooks, and removes when it has none.
var preDeleteFinalizers = []string{
	"pre-delete-finalizer.argocd.argoproj.io",
	"pre-delete-finalizer.argocd.argoproj.io/cleanup",
}

// platformApplications are the Applications of the root chart that deploy a
// platform chart, with what each one installs.
func platformApplications(t *testing.T) map[string][]map[string]any {
	t.Helper()
	out := map[string][]map[string]any{}
	for _, app := range docsOfKind(renderRootDocs(t), "Application") {
		path, _ := dig(app, "spec", "source", "path").(string)
		if !strings.HasPrefix(path, "charts/platform/") {
			continue
		}
		name, _ := dig(app, "metadata", "name").(string)
		vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
		ns, _ := dig(app, "spec", "destination", "namespace").(string)
		out[name] = installedDocs(t, path, name, ns, vals)
	}
	if len(out) < 5 {
		t.Fatalf("only %d platform Applications rendered", len(out))
	}
	return out
}

// The API server never stores an empty labels or annotations map. Argo CD
// compares a server-side applied object as the apply would leave it, and for
// a kind it has no Go type for (a CustomResourceDefinition) it keeps the
// declared empty map: the object then differs from the cluster after every
// sync, and its Application never becomes Synced.
func TestServerSideAppliedObjectsDeclareNoEmptyMetadataMap(t *testing.T) {
	installed := platformApplications(t)
	checked := 0
	for _, app := range docsOfKind(renderRootDocs(t), "Application") {
		if !slices.Contains(strs(dig(app, "spec", "syncPolicy", "syncOptions")), "ServerSideApply=true") {
			continue
		}
		name, _ := dig(app, "metadata", "name").(string)
		for _, d := range installed[name] {
			checked++
			for _, field := range []string{"labels", "annotations"} {
				if m, ok := dig(d, "metadata", field).(map[string]any); ok && len(m) == 0 {
					t.Errorf("Application %s: %v/%v declares an empty metadata.%s", name, d["kind"], dig(d, "metadata", "name"), field)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no server-side applied object rendered")
	}
}

// Argo CD's application controller rewrites an Application's source without
// a directory section that only holds defaults (recurse: false). A child
// Application that declares one differs from the cluster after every sync of
// the root Application.
func TestApplicationsDeclareNoDefaultDirectorySource(t *testing.T) {
	apps := docsOfKind(renderRootDocs(t), "Application")
	if len(apps) < 5 {
		t.Fatalf("only %d Applications rendered", len(apps))
	}
	markers := 0
	for _, app := range apps {
		name, _ := dig(app, "metadata", "name").(string)
		if path, _ := dig(app, "spec", "source", "path").(string); strings.HasSuffix(path, "/wave-marker") {
			markers++
		}
		dir, declared := dig(app, "spec", "source").(map[string]any)["directory"]
		if !declared {
			continue
		}
		d, _ := dir.(map[string]any)
		defaults := true
		for k, v := range d {
			if k != "recurse" || v != false {
				defaults = false
			}
		}
		if defaults {
			t.Errorf("Application %s declares spec.source.directory %v, which only holds defaults", name, dir)
		}
	}
	if markers == 0 {
		t.Fatal("no marker Application rendered")
	}
}

// renderRootApplication renders the root Application as the deployer installs
// it.
func renderRootApplication(t *testing.T) map[string]any {
	t.Helper()
	docs := renderChartDocs(t, rootAppChart, "officina-root-app", "argocd", map[string]any{
		"git":          map[string]any{"url": "https://git.lab.example/officina-sdv.git", "revision": "0123456789abcdef"},
		"destinations": []any{"argocd", "kyverno"},
		"rootValues":   map[string]any{"lab": map[string]any{"dnsZone": "lab.example"}},
	})
	apps := docsOfKind(docs, "Application")
	if len(apps) != 1 {
		t.Fatalf("the root chart renders %d Applications, want 1", len(apps))
	}
	return apps[0]
}

// hasPreDeleteHook reports whether a chart installs a hook that Argo CD runs
// before it deletes the Application.
func hasPreDeleteHook(docs []map[string]any) bool {
	for _, d := range docs {
		ann, _ := dig(d, "metadata", "annotations").(map[string]any)
		helm, _ := ann["helm.sh/hook"].(string)
		argo, _ := ann["argocd.argoproj.io/hook"].(string)
		for _, h := range strings.Split(helm, ",") {
			if strings.TrimSpace(h) == "pre-delete" {
				return true
			}
		}
		for _, h := range strings.Split(argo, ",") {
			if strings.TrimSpace(h) == "PreDelete" {
				return true
			}
		}
	}
	return false
}

// A platform chart with a pre-delete hook (Kyverno's webhook clean-up) makes
// Argo CD's application controller add its pre-delete finalizers to the
// chart's Application. The root Application does not declare them, so it
// leaves exactly those two finalizers to the controller: it neither reports
// them as a difference nor removes them when it syncs. Nothing else of a
// child Application is ignored.
func TestRootApplicationLeavesPreDeleteFinalizersToTheController(t *testing.T) {
	var hooked []string
	for name, docs := range platformApplications(t) {
		if hasPreDeleteHook(docs) {
			hooked = append(hooked, name)
		}
	}
	if len(hooked) == 0 {
		t.Fatal("no platform chart has a pre-delete hook: the root Application needs no ignored finalizer")
	}
	root := renderRootApplication(t)
	ignored, _ := dig(root, "spec", "ignoreDifferences").([]any)
	if len(ignored) != 1 {
		t.Fatalf("the root Application ignores %d kinds of difference, want exactly 1 (charts with a pre-delete hook: %v): %v", len(ignored), hooked, ignored)
	}
	entry, _ := ignored[0].(map[string]any)
	want := map[string]any{
		"group": "argoproj.io",
		"kind":  "Application",
		"jqPathExpressions": []any{
			`.metadata.finalizers[]? | select(. == "` + preDeleteFinalizers[0] + `" or . == "` + preDeleteFinalizers[1] + `")`,
		},
	}
	if !reflect.DeepEqual(entry, want) {
		t.Errorf("the root Application ignores\n  %v\nwant only the controller's pre-delete finalizers of an Application\n  %v", entry, want)
	}
	if opts := strs(dig(root, "spec", "syncPolicy", "syncOptions")); !slices.Contains(opts, "RespectIgnoreDifferences=true") {
		t.Errorf("the root Application's sync would remove the pre-delete finalizers: sync options %v lack RespectIgnoreDifferences=true", opts)
	}
	// The child Applications still declare only their own finalizer.
	for _, app := range docsOfKind(renderRootDocs(t), "Application") {
		for _, f := range strs(dig(app, "metadata", "finalizers")) {
			if slices.Contains(preDeleteFinalizers, f) {
				t.Errorf("Application %v declares the controller's finalizer %s", dig(app, "metadata", "name"), f)
			}
		}
	}
}

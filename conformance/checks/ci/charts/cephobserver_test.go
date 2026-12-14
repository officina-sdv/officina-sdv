// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestCephObserverNarrowIngress(t *testing.T) {
	chart := "../../../../charts/platform/object-store"
	render := func(enabled string) string {
		t.Helper()
		cmd := exec.Command("helm", "template", "object-store", chart, "--set", "global.objectStore.port=8080", "--set", "global.objectStore.gatewayPodPort=8080", "--set", "readiness.enabled="+enabled, "--set-string", "readiness.producerImage=mirror/handshake@sha256:"+strings.Repeat("b", 64), "--set-file", "readiness.config=../../../../conformance/fixtures/ceph-readiness-order/testdata/config.json")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("render: %v\n%s", err, out)
		}
		return string(out)
	}
	if strings.Contains(render("false"), "name: officina-readiness\n") {
		t.Fatal("observer enabled by default")
	}
	text := render("true")
	for _, want := range []string{"name: officina-readiness\n", "name: allow-readiness-to-mon", "app: rook-ceph-mon", "app: officina-readiness", "port: 3300", "allow command", "osd dump", "ceph-observe", "install-self", "runAsUser: 65532", "resourceNames: [rook-ceph]", "verbs: [get, patch]"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Inspect only the observer manifests, not the existing privileged Rook workloads.
	start := strings.Index(text, "# Source: object-store/templates/readiness.yaml")
	if start < 0 {
		t.Fatal("observer template absent")
	}
	for _, doc := range strings.Split(text, "\n---") {
		if !strings.Contains(doc, "# Source: object-store/templates/readiness.yaml") {
			continue
		}
		for _, bad := range []string{"rook_cluster:", "resources: [secrets]", "hostPath:", "kind: ClusterRole", "allow command \"osd ls\""} {
			if strings.Contains(doc, bad) {
				t.Errorf("unexpected observer permission %q", bad)
			}
		}
	}
}

func TestCephObserverRejectsUnscopedConfig(t *testing.T) {
	cmd := exec.Command("helm", "template", "object-store", "../../../../charts/platform/object-store", "--set", "readiness.enabled=true", "--set-string", "readiness.producerImage=mirror/handshake@sha256:"+strings.Repeat("a", 64), "--set-string", "readiness.config={}")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("rendered unscoped observer: %s", out)
	}
}

func TestCephObserverRejectsProducerImageMismatch(t *testing.T) {
	cmd := exec.Command("helm", "template", "object-store", "../../../../charts/platform/object-store", "--set", "readiness.enabled=true", "--set-string", "readiness.producerImage=mirror/handshake@sha256:"+strings.Repeat("a", 64), "--set-file", "readiness.config=../../../../conformance/fixtures/ceph-readiness-order/testdata/config.json")
	if _, err := cmd.CombinedOutput(); err == nil {
		t.Fatal("rendered mismatched producer image identity")
	}
}

func TestRootPassesObserverConfiguration(t *testing.T) {
	b, err := os.ReadFile("../../../../conformance/testdata/charts/lab-values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(b, &values); err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile("../../../../conformance/fixtures/ceph-readiness-order/testdata/config.json")
	if err != nil {
		t.Fatal(err)
	}
	wanted := map[string]any{"enabled": true, "config": string(config), "producerImage": "mirror/handshake@sha256:" + strings.Repeat("b", 64)}
	values["readiness"] = wanted
	apps := renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", values)
	child := named(apps, "Application", "object-store")
	got := dig(child, "spec", "source", "helm", "valuesObject", "readiness")
	if !reflect.DeepEqual(got, wanted) {
		t.Fatalf("observer configuration lost: %v", got)
	}
}

func TestCephDesiredAnnotations(t *testing.T) {
	config, err := os.ReadFile("../../../../conformance/fixtures/ceph-readiness-order/testdata/config.json")
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]any{"officina-sdv.github.io/readiness-policy": strings.Repeat("a", 64), "officina-sdv.github.io/readiness-store": "officina", "officina-sdv.github.io/readiness-osds": "3"}
	vals := map[string]any{"readiness": map[string]any{"enabled": true, "producerImage": "mirror/handshake@sha256:" + strings.Repeat("b", 64), "config": string(config), "metadata": metadata}}
	docs := renderChartDocs(t, "charts/platform/object-store", "object-store", "rook-ceph-operator", vals)
	if got := dig(named(docs, "CephCluster", "rook-ceph"), "metadata", "annotations"); !reflect.DeepEqual(got, metadata) {
		t.Fatalf("desired annotations lost: %v", got)
	}
	for _, v := range renderChartDocs(t, "charts/platform/object-store", "object-store", "rook-ceph-operator", nil) {
		if dig(v, "metadata", "annotations", "officina-sdv.github.io/readiness-policy") != nil {
			t.Fatal("default acquired allowance")
		}
	}
}

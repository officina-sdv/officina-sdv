// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"reflect"

	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	jsonpatch "gopkg.in/evanphx/json-patch.v4"

	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/charts"
)

func TestReadinessHealthRegistration(t *testing.T) {
	root := "../../../.."
	policy, err := os.ReadFile(root + "/internal/cephreadiness/health.lua")
	if err != nil {
		t.Fatal(err)
	}
	installed, err := os.ReadFile(root + "/bootloader/tofu/stage3-foundation/values/ceph-health.lua")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(policy, installed) {
		t.Fatal("installed health differs from tested policy")
	}
	tf, err := os.ReadFile(root + "/bootloader/tofu/stage3-foundation/argocd.tf")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`var.ceph_readiness.enabled ?`, `"resource.customizations.health.ceph.rook.io_CephCluster"`, `local.argocd_inclusions.readiness`, `local.argocd_readiness_rules`} {
		if !strings.Contains(string(tf), want) {
			t.Errorf("missing conditional binding %s", want)
		}
	}
	if strings.Contains(string(tf), "useOpenLibs") {
		t.Fatal("expanded health libraries")
	}
	generated, err := charts.ArgoCDInclusions(root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(generated, []byte("CephClient")) {
		t.Fatal("observer client absent from watch generation")
	}
}

func TestReadinessPermissionsAreExact(t *testing.T) {
	rules := readRuleFile(t, "argocd-clusterrole-readiness.yaml")
	if len(rules) != 1 || !reflect.DeepEqual(rules["ceph.rook.io/cephclients"], []string{"create", "delete", "get", "list", "patch", "update", "watch"}) {
		t.Fatalf("unexpected grants %v", rules)
	}
}

func TestReceiptOwnershipPreservesOnlyObservationFields(t *testing.T) {
	data, err := os.ReadFile("../../../../conformance/testdata/charts/lab-values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var vals map[string]any
	if err := yaml.Unmarshal(data, &vals); err != nil {
		t.Fatal(err)
	}
	vals["readiness"] = map[string]any{"enabled": true}
	app := named(renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", vals), "Application", "object-store")
	differences, ok := dig(app, "spec", "ignoreDifferences").([]any)
	if !ok || len(differences) != 1 {
		t.Fatal("missing exact receipt ownership")
	}
	rule := differences[0].(map[string]any)
	if rule["group"] != "ceph.rook.io" || rule["kind"] != "CephCluster" || rule["namespace"] != "rook-ceph" || rule["name"] != "rook-ceph" {
		t.Fatal("broad ownership exception")
	}
	expressions := rule["jqPathExpressions"].([]any)
	if len(expressions) != 1 {
		t.Fatal("unexpected ownership rules")
	}
	expression := expressions[0].(string)
	live := []byte(`{"metadata":{"annotations":{"officina-sdv.github.io/cr-version":"1","officina-sdv.github.io/cr-unknown":"old","officina-sdv.github.io/readiness-policy":"old-policy","other":"live"}},"status":{"phase":"Ready"},"spec":{"value":"live"}}`)
	cmd := exec.Command("jq", "-c", "del("+expression+")")
	cmd.Stdin = bytes.NewReader(live)
	normalised, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(normalised, &obj); err != nil {
		t.Fatal(err)
	}
	a := dig(obj, "metadata", "annotations").(map[string]any)
	if len(a) != 2 || a["officina-sdv.github.io/readiness-policy"] != "old-policy" || a["other"] != "live" {
		t.Fatal("ownership ignored desired or unrelated fields")
	}
	// Exercise the retained merge-patch algorithm for a custom resource. This
	// is a local model, not a running Argo controller or cache.
	patch, err := jsonpatch.CreateMergePatch(normalised, live)
	if err != nil {
		t.Fatal(err)
	}
	target := []byte(`{"metadata":{"annotations":{"officina-sdv.github.io/readiness-policy":"new-policy","other":"desired"}},"status":{"phase":"Ready"},"spec":{"value":"desired"}}`)
	restored, err := jsonpatch.MergePatch(target, patch)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(restored, &obj); err != nil {
		t.Fatal(err)
	}
	a = dig(obj, "metadata", "annotations").(map[string]any)
	if a["officina-sdv.github.io/cr-version"] != "1" || a["officina-sdv.github.io/readiness-policy"] != "new-policy" || a["other"] != "desired" || dig(obj, "spec", "value") != "desired" {
		t.Fatal("self-heal model lost receipt or desired fields")
	}
	options := dig(app, "spec", "syncPolicy", "syncOptions").([]any)
	found := false
	for _, v := range options {
		found = found || v == "RespectIgnoreDifferences=true"
	}
	if !found {
		t.Fatal("ownership ignored only for diff, not apply")
	}
	vals["readiness"] = map[string]any{"enabled": false}
	app = named(renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", vals), "Application", "object-store")
	if dig(app, "spec", "ignoreDifferences") != nil {
		t.Fatal("default gained receipt ownership override")
	}
}

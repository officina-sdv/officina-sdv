// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"reflect"
	"testing"
)

// deployerGroup is the group of the deployer's per-run client certificate,
// which runs the smoke checks.
const deployerGroup = "officina:deployer"

// smoke.netpol runs curl in the probe client with pod exec. The smoke
// Application grants exactly that, create on pods/exec, in officina-smoke
// only, to the deployer's group only; no other Role of the chart grants exec.
func TestSmokeProbeExecIsGrantedToTheDeployerOnly(t *testing.T) {
	docs := renderSmoke(t, nil)
	role := named(docs, "Role", "smoke-probe-exec")
	if role == nil {
		t.Fatal("the smoke Application renders no Role smoke-probe-exec")
	}
	if ns := dig(role, "metadata", "namespace"); ns != "officina-smoke" {
		t.Errorf("Role namespace %v, want officina-smoke", ns)
	}
	wantRules := []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"pods/exec"}, "verbs": []any{"create"}}}
	if rules := role["rules"]; !reflect.DeepEqual(rules, wantRules) {
		t.Errorf("rules %v, want only create on pods/exec", rules)
	}
	binding := named(docs, "RoleBinding", "smoke-probe-exec")
	if binding == nil {
		t.Fatal("the smoke Application renders no RoleBinding smoke-probe-exec")
	}
	if ns := dig(binding, "metadata", "namespace"); ns != "officina-smoke" {
		t.Errorf("RoleBinding namespace %v, want officina-smoke", ns)
	}
	if ref := anyMap(binding["roleRef"]); ref["kind"] != "Role" || ref["name"] != "smoke-probe-exec" {
		t.Errorf("roleRef %v, want the Role smoke-probe-exec", ref)
	}
	wantSubjects := []any{map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": deployerGroup}}
	if subjects := binding["subjects"]; !reflect.DeepEqual(subjects, wantSubjects) {
		t.Errorf("subjects %v, want only the group %s", subjects, deployerGroup)
	}
	for _, d := range docs {
		if (d["kind"] != "Role" && d["kind"] != "ClusterRole") || dig(d, "metadata", "name") == "smoke-probe-exec" {
			continue
		}
		for _, r := range anyList(d["rules"]) {
			for _, res := range anyList(anyMap(r)["resources"]) {
				if res == "pods/exec" || res == "*" {
					t.Errorf("%v %v also grants %v", d["kind"], dig(d, "metadata", "name"), res)
				}
			}
		}
		if d["kind"] == "ClusterRole" {
			t.Errorf("the smoke chart renders a ClusterRole %v", fmt.Sprint(dig(d, "metadata", "name")))
		}
	}
}

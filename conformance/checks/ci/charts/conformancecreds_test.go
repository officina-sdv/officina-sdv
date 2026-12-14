// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func docsOfKind(docs []map[string]any, kind string) []map[string]any {
	var out []map[string]any
	for _, d := range docs {
		if d["kind"] == kind {
			out = append(out, d)
		}
	}
	return out
}

func strs(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

// On test labs the conformance chart lets officina-handshake (the sso job
// and the rotation workflow) write the runner's identity-provider
// credentials into one Secret of the conformance namespace, and the sso job
// alone the smoke users' passwords into another, and nothing more.
func TestConformanceChartLetsHandshakeWriteTheRunnerCredentials(t *testing.T) {
	if docs := renderConformanceChart(t, false); len(docsOfKind(docs, "Role"))+len(docsOfKind(docs, "RoleBinding")) != 0 {
		t.Error("conformance disabled renders a Role or RoleBinding")
	}
	docs := renderConformanceChart(t, true)
	rules := map[string][]string{}
	for _, role := range docsOfKind(docs, "Role") {
		md, _ := role["metadata"].(map[string]any)
		if md["namespace"] != "officina-conformance" {
			t.Errorf("Role %v outside the conformance namespace", md)
		}
		var got []string
		for _, r := range role["rules"].([]any) {
			rule := r.(map[string]any)
			if !slices.Equal(strs(rule["apiGroups"]), []string{""}) || !slices.Equal(strs(rule["resources"]), []string{"secrets"}) {
				t.Errorf("rule %v grants more than core secrets", rule)
			}
			verbs := strs(rule["verbs"])
			slices.Sort(verbs)
			got = append(got, strings.Join(verbs, ",")+"@"+strings.Join(strs(rule["resourceNames"]), ","))
		}
		slices.Sort(got)
		rules[fmt.Sprint(md["name"])] = got
	}
	wantRules := map[string][]string{
		"officina-conformance-credentials": {"create@", "delete,get,patch,update@officina-conformance-keycloak"},
		"officina-conformance-smoke-users": {"delete,get,patch,update@officina-conformance-smoke-users"},
	}
	if fmt.Sprint(rules) != fmt.Sprint(wantRules) {
		t.Errorf("Role rules %v, want %v", rules, wantRules)
	}
	subjects := map[string][]string{}
	for _, b := range docsOfKind(docs, "RoleBinding") {
		bmd, _ := b["metadata"].(map[string]any)
		ref, _ := b["roleRef"].(map[string]any)
		if bmd["namespace"] != "officina-conformance" || ref["kind"] != "Role" || ref["name"] != bmd["name"] {
			t.Errorf("RoleBinding %v -> %v", bmd, ref)
		}
		var got []string
		for _, s := range b["subjects"].([]any) {
			m := s.(map[string]any)
			got = append(got, fmt.Sprint(m["kind"], ":", m["namespace"], "/", m["name"]))
		}
		slices.Sort(got)
		subjects[fmt.Sprint(bmd["name"])] = got
	}
	wantSubjects := map[string][]string{
		"officina-conformance-credentials": {"ServiceAccount:officina-handshake/officina-handshake", "ServiceAccount:officina-handshake/officina-secret-rotation"},
		// Only the sso job, which creates the smoke users, writes their passwords.
		"officina-conformance-smoke-users": {"ServiceAccount:officina-handshake/officina-handshake"},
	}
	if fmt.Sprint(subjects) != fmt.Sprint(wantSubjects) {
		t.Errorf("RoleBinding subjects %v, want %v", subjects, wantSubjects)
	}
	// No ExternalSecret: the wave-0 Application cannot wait for the store.
	if es := docsOfKind(docs, "ExternalSecret"); len(es) != 0 {
		t.Errorf("the conformance chart renders %d ExternalSecrets", len(es))
	}
}

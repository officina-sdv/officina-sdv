// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"slices"
	"testing"
)

// The break-glass reconciliation runs hourly, and the handshake may keep
// the alerts in officina-system: the alert ConfigMap and Events, nothing
// else there.
func TestBreakGlassReconciliationJob(t *testing.T) {
	docs, _ := renderClients(t)
	cj := named(docs, "CronJob", "officina-handshake-reconcile-break-glass")
	if cj == nil {
		t.Fatal("no CronJob officina-handshake-reconcile-break-glass")
	}
	if dig(cj, "spec", "schedule") == nil || dig(cj, "spec", "concurrencyPolicy") != "Forbid" {
		t.Errorf("schedule %v concurrency %v", dig(cj, "spec", "schedule"), dig(cj, "spec", "concurrencyPolicy"))
	}
	requireRestricted(t, "reconcile-break-glass", podSpec(t, cj))
	if a := args(podSpec(t, cj)); len(a) == 0 || a[0] != "reconcile-break-glass" {
		t.Errorf("args %v", a)
	}
	var role map[string]any
	for _, r := range docsOfKind(docs, "Role") {
		if dig(r, "metadata", "name") == "officina-handshake-alerts" && dig(r, "metadata", "namespace") == "officina-system" {
			role = r
		}
	}
	if role == nil {
		t.Fatal("no Role officina-handshake-alerts in officina-system")
	}
	for _, rule := range anyList(role["rules"]) {
		m := rule.(map[string]any)
		res := strs(m["resources"])
		switch {
		case slices.Equal(res, []string{"configmaps"}):
			if names := strs(m["resourceNames"]); len(names) > 0 && !slices.Equal(names, []string{"break-glass-alerts"}) {
				t.Errorf("configmap rule names %v", names)
			}
		case slices.Equal(res, []string{"events"}):
		default:
			t.Errorf("the handshake may reach %v in officina-system", res)
		}
	}
	bound := false
	for _, rb := range docsOfKind(docs, "RoleBinding") {
		if dig(rb, "metadata", "namespace") == "officina-system" && dig(rb, "roleRef", "name") == "officina-handshake-alerts" {
			bound = true
		}
	}
	if !bound {
		t.Error("the alerts Role is not bound")
	}
}

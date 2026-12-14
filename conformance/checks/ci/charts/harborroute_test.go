// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"strings"
	"testing"
)

// The registry's local sign-in (the UI page and POST /c/login) is refused
// at the gateway: the route of harbor.<zone> has a rule without a backend
// for each, and no rule that forwards everything else.
func TestHarborLocalSignInRefusedAtTheGateway(t *testing.T) {
	tf, err := os.ReadFile("../../../../bootloader/tofu/stage3-foundation/harbor.tf")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`{ path = "/account/sign-in" }`, `{ path = "/c/login", method = "POST" }`, `defaultBackend = false`} {
		if !strings.Contains(string(tf), want) {
			t.Errorf("harbor.tf route lacks %s", want)
		}
	}
	docs := renderChartDocs(t, "bootloader/tofu/stage3-foundation/charts/route", "harbor-route", "harbor", map[string]any{
		"host": "harbor", "dnsZone": "lab1.example.org", "defaultBackend": false, "port": 8080,
		"podLabels":    map[string]any{"app": "harbor"},
		"blockedPaths": []any{map[string]any{"path": "/account/sign-in"}, map[string]any{"path": "/c/login", "method": "POST"}},
	})
	r := named(docs, "HTTPRoute", "harbor-refused")
	if r == nil {
		t.Fatal("no HTTPRoute harbor-refused")
	}
	rules := anyList(dig(r, "spec", "rules"))
	if len(rules) != 2 {
		t.Fatalf("rules %v, want the two refused paths only", rules)
	}
	want := []string{"/account/sign-in ", "/c/login POST"}
	for i, rule := range rules {
		m := rule.(map[string]any)
		if m["backendRefs"] != nil {
			t.Errorf("rule %d forwards to %v", i, m["backendRefs"])
		}
		match := anyList(m["matches"])[0].(map[string]any)
		got := strings.TrimSpace(dig(match, "path", "value").(string) + " " + func() string { s, _ := match["method"].(string); return s }())
		if got != strings.TrimSpace(want[i]) || dig(match, "path", "type") != "PathPrefix" {
			t.Errorf("rule %d matches %v", i, match)
		}
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package conf

import "testing"

// conf.argocd-sso is part of the conformance suite, which has 30 scenarios.
func TestArgoCDSignInScenarioIsRegistered(t *testing.T) {
	found := false
	for _, c := range Checks() {
		if c.Name == "conf.argocd-sso" {
			found = true
		}
	}
	if !found {
		t.Error("conf.argocd-sso is not in the conformance suite")
	}
	// Thirty scenarios and the documented-commands check, with conf.test-lab.
	if n := len(Checks()); n != 31 {
		t.Errorf("%d conformance scenarios, want 31", n)
	}
	if _, ok := DocsCommands()["conf.argocd-sso"]; !ok {
		t.Error("conf.argocd-sso declares no documented command")
	}
}

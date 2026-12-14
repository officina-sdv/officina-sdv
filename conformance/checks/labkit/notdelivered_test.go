// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit_test

import (
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// The parts of the smoke checks that this release does not deliver are
// listed in one place. A listed part is not delivered; any other part of
// the same or another check is.
func TestNotDeliveredPartsAreListedOnce(t *testing.T) {
	for check, parts := range labkit.NotDeliveredParts {
		if len(parts) == 0 {
			t.Errorf("%s lists no part", check)
		}
		for i, part := range parts {
			if !labkit.NotDelivered(check, part) {
				t.Errorf("%s: %q is listed but reported delivered", check, part)
			}
			if slices.Contains(parts[i+1:], part) {
				t.Errorf("%s: %q is listed twice", check, part)
			}
		}
		if labkit.NotDelivered(check, "a part nobody listed") {
			t.Errorf("%s: an unlisted part is reported not delivered", check)
		}
	}
	for _, check := range []string{"smoke.sso", "smoke.audit"} {
		if len(labkit.NotDeliveredParts[check]) == 0 {
			t.Errorf("%s has no parts not delivered in this release", check)
		}
	}
	if labkit.NotDelivered("smoke.cluster", "nodes") {
		t.Error("a check without a list has a part not delivered")
	}
}

// Skipped parts do not decide the verdict: the problems of the parts that
// ran do. Each skipped part is named in the observations as not delivered
// in this release and listed in the details.
func TestUndeliveredPartsAreReportedNotJudged(t *testing.T) {
	var p labkit.Problems
	u := labkit.Undelivered{}
	u.Add("single sign-on of argocd")
	u.Add("CI robot accounts")
	rep := u.Report(p, map[string]any{"x": 1})
	if rep.Verdict != checks.Pass {
		t.Errorf("verdict %s, want pass", rep.Verdict)
	}
	want := []string{"single sign-on of argocd: not delivered in this release", "CI robot accounts: not delivered in this release"}
	if !slices.Equal(rep.Observations, want) {
		t.Errorf("observations %q, want %q", rep.Observations, want)
	}
	if got, _ := rep.Details["notDelivered"].([]string); !slices.Equal(got, []string{"single sign-on of argocd", "CI robot accounts"}) || rep.Details["x"] != 1 {
		t.Errorf("details %v", rep.Details)
	}

	p.Addf("smoke-norole: sign-in failed")
	rep = u.Report(p, map[string]any{})
	if rep.Verdict != checks.Fail || len(rep.Observations) != 3 || rep.Observations[0] != "smoke-norole: sign-in failed" {
		t.Errorf("with a problem: verdict %s observations %q", rep.Verdict, rep.Observations)
	}

	rep = labkit.Undelivered{}.Report(nil, map[string]any{})
	if got, ok := rep.Details["notDelivered"].([]string); !ok || got == nil || len(got) != 0 || rep.Verdict != checks.Pass {
		t.Errorf("nothing skipped: verdict %s details %v", rep.Verdict, rep.Details)
	}
}

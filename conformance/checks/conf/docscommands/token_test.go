// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// A deployer command whose device sign-in the runner's sign-in helper
// completes needs no browser classification: registered as interactive
// none, it runs. A token precondition no longer counts: the deployer accepts
// no token, so the same entry with it is weaker than its rule.
func TestSignInHelperPreconditionRuns(t *testing.T) {
	entryWith := func(precondition string) string {
		return "  - command: officina-bootloader smoke\n    page: docs/user/using-the-lab.md\n    check: conf.docs-commands\n" +
			"    kind: command\n    preconditions:\n      - " + precondition + "\n" +
			"    substitutions: {}\n    interactive: none\n    destructive: false\n"
	}
	r := newRepo(t)
	r.page("docs/user/using-the-lab.md", "officina-bootloader smoke")
	r.registry(entryWith("the runner's sign-in helper completes the device sign-in as the run's smoke user holding officina-admin"))
	sh := &fakeShell{}
	rep := evaluate(t, r.in(sh))
	if rep.Verdict != checks.Pass || len(sh.scripts) != 1 {
		t.Errorf("verdict %s, scripts %d: %v", rep.Verdict, len(sh.scripts), rep.Observations)
	}

	r.registry(entryWith("signed in with a token of a smoke user holding officina-admin"))
	sh = &fakeShell{}
	rep = evaluate(t, r.in(sh))
	if rep.Verdict != checks.Fail || len(sh.scripts) != 0 {
		t.Fatalf("token precondition: verdict %s, scripts %d", rep.Verdict, len(sh.scripts))
	}
	requireObservation(t, rep, "registered as interactive none, the classification rules need browser")
}

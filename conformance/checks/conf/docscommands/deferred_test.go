// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/docscommands"
)

func deferredRepo(t *testing.T) *repo {
	t.Helper()
	destroy := "officina-bootloader destroy --confirm-lab <lab name> --export-to <path>"
	apply := `officina-bootloader apply --operator "<your name>"`
	login := "officina-bootloader login"
	r := newRepo(t)
	r.page("docs/guides/lab-reset.md", destroy, apply, login)
	r.registry(
		entry(destroy, "docs/guides/lab-reset.md", "conf.destroy-guard", "browser", true,
			`subst:{"<lab name>": "lab file name", "<path>": "run export directory"}`),
		entry(apply, "docs/guides/lab-reset.md", "conf.operator-auth", "browser", true, `subst:{"<your name>": "run operator"}`),
		entry(login, "docs/guides/lab-reset.md", "conf.operator-auth", "browser", false),
	)
	return r
}

// In the install run of the sequence, entries delegated to the destroy
// scenario are deferred and listed with their forms; every other entry is
// still confirmed in the run.
func TestDeferredEntries(t *testing.T) {
	in := deferredRepo(t).in(&fakeShell{}, ranForms("conf.operator-auth", "officina-bootloader login", `officina-bootloader apply --operator "<your name>"`))
	in.Options = map[string]string{docscommands.OptionDeferred: "conf.destroy-guard"}
	rep := evaluate(t, in)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	b, err := json.Marshal(rep.Details["deferred"])
	if err != nil {
		t.Fatal(err)
	}
	var got []docscommands.Deferred
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Check != "conf.destroy-guard" || !strings.HasPrefix(got[0].Command, "officina-bootloader destroy") ||
		got[0].Page != "docs/guides/lab-reset.md" {
		t.Errorf("deferred %+v", got)
	}

	// Only the destroy scenario may be deferred; any other check fails the
	// check before anything else, including conf.install-time, whose apply
	// form conf.operator-auth confirms.
	for _, c := range []string{"conf.operator-auth", "conf.install-time"} {
		in = deferredRepo(t).in(&fakeShell{})
		in.Options = map[string]string{docscommands.OptionDeferred: "conf.destroy-guard," + c}
		rep = evaluate(t, in)
		if rep.Verdict != checks.Fail {
			t.Fatalf("%s: verdict %s", c, rep.Verdict)
		}
		requireObservation(t, rep, c+" cannot be deferred; only conf.destroy-guard can")
	}

	// Without the option nothing is deferred.
	rep = evaluate(t, deferredRepo(t).in(&fakeShell{}, ranForms("conf.operator-auth", "officina-bootloader login",
		`officina-bootloader apply --operator "<your name>"`)))
	requireObservation(t, rep, "conf.destroy-guard did not run in this run")
}

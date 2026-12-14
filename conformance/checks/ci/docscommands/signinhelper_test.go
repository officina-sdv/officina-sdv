// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/docscommands"
)

// A deployer command needs no browser classification when the runner's
// sign-in helper completes its device sign-in; the deployer accepts no
// token, so a token precondition does not count, and login always signs in
// through the browser.
func TestSignInHelperPrecondition(t *testing.T) {
	helper := "the runner's sign-in helper completes the device sign-in as the run's smoke user holding officina-admin"
	for name, c := range map[string]struct {
		entry docscommands.Entry
		want  string
	}{
		"helper":       {docscommands.Entry{Command: "officina-bootloader smoke", Preconditions: []string{helper}}, docscommands.InteractiveNone},
		"token":        {docscommands.Entry{Command: "officina-bootloader smoke", Preconditions: []string{"signed in with a token of a smoke user holding officina-admin"}}, docscommands.InteractiveBrowser},
		"no sign-in":   {docscommands.Entry{Command: "officina-bootloader smoke"}, docscommands.InteractiveBrowser},
		"login":        {docscommands.Entry{Command: "officina-bootloader login", Preconditions: []string{helper}}, docscommands.InteractiveBrowser},
		"not deployer": {docscommands.Entry{Command: "argocd app list", Preconditions: []string{"ARGOCD_AUTH_TOKEN holds a token"}}, docscommands.InteractiveNone},
	} {
		if _, got := docscommands.RequiredFor(c.entry); got != c.want {
			t.Errorf("%s: interactive %q, want %q", name, got, c.want)
		}
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package conf

import "testing"

// conf.docs-commands is part of the conformance suite.
func TestDocsCommandsIsRegistered(t *testing.T) {
	for _, c := range Checks() {
		if c.Name == "conf.docs-commands" {
			return
		}
	}
	t.Error("conf.docs-commands is not in the conformance suite")
}

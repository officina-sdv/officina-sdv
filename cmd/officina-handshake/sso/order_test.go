// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sso_test

import "testing"

// The admin API returns lists in its own order and leaves empty lists out.
func TestSecondRunIgnoresTheAPIsListOrder(t *testing.T) {
	e := newEnv()
	e.run(t)
	e.kc.reorder = true
	if res := e.run(t); res.Changes != 0 {
		t.Errorf("second run with reordered lists changes %d (%v), want 0", res.Changes, res.Changed)
	}
}

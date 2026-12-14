// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestSmokeLeavesPendingRecord(t *testing.T) {
	for _, c := range []struct {
		name   string
		passed bool
		code   int
	}{
		{"pass", true, exitOK},
		{"fail", false, exitSmokeOrDeviation},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newLabEnv(t, "zero-change", false)
			e.smokePassed = c.passed
			r := e.run("smoke")
			if r.code != c.code {
				t.Fatalf("exit %d, want %d; stderr %s", r.code, c.code, r.stderr)
			}
			if e.smokeCalls != 1 {
				t.Errorf("smoke checks ran %d times, want 1", e.smokeCalls)
			}
			// smoke never uploads or changes a pending evidence record and
			// never writes an evidence record of its own.
			e.requirePendingRecordKept()
			e.requireNoServerWrite()
		})
	}
}

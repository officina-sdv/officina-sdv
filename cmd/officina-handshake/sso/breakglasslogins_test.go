// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"context"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
)

// The reconciliation gets every login of the break-glass user since its
// last run, not only the newest.
func TestBreakGlassLoginsSince(t *testing.T) {
	e := newEnv()
	e.run(t)
	m := e.realm("master")
	bg, _ := userByName(m, sso.BreakGlassUser)
	m.logins = map[string][]time.Time{bg.ID: {now.Add(-2 * time.Hour), now.Add(time.Minute), now.Add(2 * time.Minute), now.Add(3 * time.Minute)}}
	m.lastLogin[bg.ID] = now.Add(3 * time.Minute)
	got, err := sso.BreakGlassLogins(context.Background(), e.kc, e.store, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Errorf("%d logins since the last run, want the three after it: %v", len(got), got)
	}
}

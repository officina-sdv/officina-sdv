// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harbor_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
)

// Every handshake session with the admin account is recorded in the
// custom metadata of the admin password's entry, which the rotation keeps
// (with the other metadata, such as the last issue).
func TestHandshakeSessionsAreRecorded(t *testing.T) {
	e := newEnv()
	e.store.entries[harbor.AdminPath].Metadata["issuedAt"] = "2026-10-30T08:00:00Z"
	e.run(t)
	md := e.store.entries[harbor.AdminPath].Metadata
	if !strings.Contains(md[harbor.SessionsMetadataKey], strconv.FormatInt(e.clock.Unix(), 10)) {
		t.Errorf("sessions %q lack this run's session", md[harbor.SessionsMetadataKey])
	}
	if md["issuedAt"] != "2026-10-30T08:00:00Z" {
		t.Errorf("the rotation dropped issuedAt: %v", md)
	}
	if md["rotatedAt"] != e.clock.UTC().Format(time.RFC3339) {
		t.Errorf("rotatedAt %q", md["rotatedAt"])
	}
	if !harbor.IsHandshakeSession(md, e.clock.Add(30*time.Second)) || harbor.IsHandshakeSession(md, e.clock.Add(time.Hour)) {
		t.Error("session matching is wrong")
	}
}

// The reconciliation's admin logins leave out the handshake's own
// sessions, including the one it makes to read them.
func TestAdminLoginsExcludeHandshakeSessions(t *testing.T) {
	e := newEnv()
	e.run(t) // an earlier handshake session, at e.clock
	earlier := e.clock
	e.clock = earlier.Add(2 * time.Hour)
	real := earlier.Add(time.Hour)
	e.h.adminLogins = []time.Time{e.clock, earlier, real}
	got, err := harbor.AdminLogins(context.Background(), e.cfg, e.h, e.store)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Equal(real) {
		t.Errorf("admin logins %v, want only %v", got, real)
	}
}

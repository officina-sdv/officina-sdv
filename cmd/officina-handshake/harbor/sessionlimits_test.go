// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harbor_test

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
)

// reconciledKey is the custom metadata key of the admin password's entry
// that holds the start of the last reconciliation of the registry's logins.
const reconciledKey = "reconciledAt"

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// sessionList is n session starts, step apart, the last one at last, as the
// handshake records them: Unix seconds, comma-separated, newest last.
func sessionList(last time.Time, n int, step time.Duration) string {
	list := make([]string, n)
	for i := range list {
		list[i] = strconv.FormatInt(last.Add(-time.Duration(n-1-i)*step).Unix(), 10)
	}
	return strings.Join(list, ",")
}

// earlierList is the same list as earlier versions recorded it: RFC 3339
// times.
func earlierList(last time.Time, n int, step time.Duration) string {
	list := make([]string, n)
	for i := range list {
		list[i] = stamp(last.Add(-time.Duration(n-1-i) * step))
	}
	return strings.Join(list, ",")
}

func (e *env) rotate(t *testing.T) {
	t.Helper()
	if _, err := harbor.RotateAdmin(context.Background(), e.cfg, e.h, e.store); err != nil {
		t.Fatalf("admin session at %s: %v", stamp(e.clock), err)
	}
}

func (e *env) sessions() string {
	return e.store.entries[harbor.AdminPath].Metadata[harbor.SessionsMetadataKey]
}

// Any number of admin sessions keeps working: the recorded list never
// exceeds the 512 bytes the secret store accepts for a custom metadata
// value, the oldest sessions leave first, and the session just made is
// still recognised as the handshake's own.
func TestSessionsStayWithinTheSecretStoreLimit(t *testing.T) {
	e := newEnv()
	for i := range 60 {
		e.clock = now.Add(time.Duration(i) * 10 * time.Minute)
		e.rotate(t)
		got := e.sessions()
		if len(got) > 512 {
			t.Fatalf("after %d sessions the list has %d bytes", i+1, len(got))
		}
		if !strings.HasSuffix(got, strconv.FormatInt(e.clock.Unix(), 10)) {
			t.Fatalf("after %d sessions the list does not end with this session: %q", i+1, got)
		}
		md := e.store.entries[harbor.AdminPath].Metadata
		if !harbor.IsHandshakeSession(md, e.clock.Add(20*time.Second)) || harbor.IsHandshakeSession(md, e.clock.Add(5*time.Minute)) {
			t.Fatalf("after %d sessions the session matching is wrong", i+1)
		}
	}
	// 46 times in Unix seconds fit in 512 bytes: the newest 46 remain, in
	// order.
	want := sessionList(e.clock, 46, 10*time.Minute)
	if len(want) != 505 || e.sessions() != want {
		t.Errorf("sessions\n got %q\nwant %q (%d bytes)", e.sessions(), want, len(want))
	}
}

// A lab whose list is already as long as the secret store accepts in the
// earlier form (24 RFC 3339 times, 503 bytes) is not blocked: the list is
// written in the shorter form, every session of it is kept and still
// recognised, and the other metadata stays.
func TestFullSessionListDoesNotBlockTheNextSession(t *testing.T) {
	e := newEnv()
	full := earlierList(now.Add(-10*time.Minute), 24, 10*time.Minute)
	if len(full) != 503 {
		t.Fatalf("the list of 24 sessions has %d bytes, want 503", len(full))
	}
	md := e.store.entries[harbor.AdminPath].Metadata
	md[harbor.SessionsMetadataKey], md["issuedAt"] = full, "2026-10-30T08:00:00Z"
	e.rotate(t)
	if want := sessionList(now, 25, 10*time.Minute); e.sessions() != want {
		t.Errorf("sessions\n got %q\nwant %q", e.sessions(), want)
	}
	if after := e.store.entries[harbor.AdminPath].Metadata; !harbor.IsHandshakeSession(after, now.Add(-240*time.Minute+10*time.Second)) {
		t.Error("the oldest session of the earlier list is no longer recognised")
	}
	if got := e.store.entries[harbor.AdminPath].Metadata["issuedAt"]; got != "2026-10-30T08:00:00Z" {
		t.Errorf("issuedAt %q", got)
	}
	if len(e.h.logins) != 1 {
		t.Errorf("%d registry logins, want 1", len(e.h.logins))
	}
}

// A list longer than the secret store accepts (which only an earlier
// version could have asked for) and entries that are no times are no
// obstacle either.
func TestSessionListIsRepaired(t *testing.T) {
	e := newEnv()
	e.store.entries[harbor.AdminPath].Metadata[harbor.SessionsMetadataKey] = "not-a-time," + earlierList(now.Add(-time.Minute), 50, time.Minute) + ",,"
	e.rotate(t)
	if want := sessionList(now, 46, time.Minute); e.sessions() != want {
		t.Errorf("sessions\n got %q\nwant %q", e.sessions(), want)
	}
}

// Sessions older than the reconciliation ever looks back (seven days) are
// dropped, whatever the length of the list.
func TestOldSessionsAreDropped(t *testing.T) {
	e := newEnv()
	unix := func(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }
	kept, recent := now.Add(-6*24*time.Hour), now.Add(-time.Hour)
	e.store.entries[harbor.AdminPath].Metadata[harbor.SessionsMetadataKey] = strings.Join([]string{
		stamp(now.AddDate(0, 0, -30)), unix(now.AddDate(0, 0, -8)), stamp(kept), unix(recent),
	}, ",")
	e.rotate(t)
	want := strings.Join([]string{unix(kept), unix(recent), unix(now)}, ",")
	if e.sessions() != want {
		t.Errorf("sessions\n got %q\nwant %q", e.sessions(), want)
	}
}

// The entry has room for 64 custom metadata keys. When the session's key
// would be the 65th, the session is refused before the login, with an error
// that names the limit.
func TestSessionNeedsRoomForItsKey(t *testing.T) {
	e := newEnv()
	md := e.store.entries[harbor.AdminPath].Metadata
	for i := len(md); i < 64; i++ {
		md[fmt.Sprintf("foreign%02d", i)] = "v"
	}
	_, err := harbor.RotateAdmin(context.Background(), e.cfg, e.h, e.store)
	if err == nil || !strings.Contains(err.Error(), "64") || !strings.Contains(err.Error(), "custom metadata") {
		t.Errorf("error %v, want one naming the 64 keys of the custom metadata", err)
	}
	if len(e.h.logins) != 0 {
		t.Error("the registry was logged in to without a recorded session")
	}
}

// The rotation checks the metadata it is about to store before it changes
// the registry's password: a password the secret store entry cannot be
// completed for is never set.
func TestRotationChecksTheMetadataBeforeTheRegistry(t *testing.T) {
	e := newEnv()
	md := e.store.entries[harbor.AdminPath].Metadata
	delete(md, "rotatedAt")
	md[harbor.SessionsMetadataKey] = stamp(now.Add(-time.Hour))
	for i := len(md); i < 64; i++ {
		md[fmt.Sprintf("foreign%02d", i)] = "v"
	}
	_, err := harbor.RotateAdmin(context.Background(), e.cfg, e.h, e.store)
	if err == nil || !strings.Contains(err.Error(), "64") {
		t.Errorf("error %v, want one naming the 64 keys", err)
	}
	if e.h.adminPassword != firstAdmin || e.store.entries[harbor.AdminPath].Data["password"] != firstAdmin {
		t.Error("the admin password changed although its entry could not be completed")
	}
}

// After more sessions than the list holds, the reconciliation still tells
// the handshake's sessions from a break-glass login: it reads the logins
// since its last run, which the list covers.
func TestAdminLoginsAfterManySessions(t *testing.T) {
	e := newEnv()
	var logins []time.Time
	for i := range 80 {
		e.clock = now.Add(time.Duration(i) * 10 * time.Minute)
		e.rotate(t)
		logins = append(logins, e.clock.Add(2*time.Second))
		if i == 59 {
			// The reconciliation ran here.
			e.store.entries[harbor.AdminPath].Metadata[reconciledKey] = stamp(e.clock.Add(time.Minute))
		}
	}
	reconciled := now.Add(59*10*time.Minute + time.Minute)
	before := reconciled.Add(-30 * time.Minute) // reported by the earlier reconciliation
	breakGlass := e.clock.Add(-5 * time.Minute)
	e.clock = e.clock.Add(10 * time.Minute)
	e.h.adminLogins = append([]time.Time{e.clock.Add(time.Second), breakGlass, before}, logins...)
	got, err := harbor.AdminLogins(context.Background(), e.cfg, e.h, e.store)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Equal(breakGlass) {
		t.Errorf("admin logins %v, want only %v", got, breakGlass)
	}
}

// Without an earlier reconciliation, and after one that is older, the
// logins of the last seven days are read; a login in the minute before the
// last reconciliation is read again.
func TestAdminLoginsLookBackSevenDaysAtMost(t *testing.T) {
	old, recent := now.AddDate(0, 0, -8), now.Add(-6*24*time.Hour)
	cases := map[string]struct {
		reconciled string
		logins     []time.Time
		want       []time.Time
	}{
		"first reconciliation":       {"", []time.Time{recent, old}, []time.Time{recent}},
		"a reconciliation long ago":  {stamp(now.AddDate(0, 0, -20)), []time.Time{recent, old}, []time.Time{recent}},
		"an unreadable marker":       {"yesterday", []time.Time{recent, old}, []time.Time{recent}},
		"the minute before the last": {stamp(now.Add(-time.Hour)), []time.Time{now.Add(-time.Hour - 30*time.Second), now.Add(-2 * time.Hour)}, []time.Time{now.Add(-time.Hour - 30*time.Second)}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv()
			if c.reconciled != "" {
				e.store.entries[harbor.AdminPath].Metadata[reconciledKey] = c.reconciled
			}
			e.h.adminLogins = c.logins
			got, err := harbor.AdminLogins(context.Background(), e.cfg, e.h, e.store)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.want) || (len(got) == 1 && !got[0].Equal(c.want[0])) {
				t.Errorf("admin logins %v, want %v", got, c.want)
			}
			if md := e.store.entries[harbor.AdminPath].Metadata; md[reconciledKey] != c.reconciled {
				t.Errorf("the marker changed to %q", md[reconciledKey])
			}
		})
	}
}

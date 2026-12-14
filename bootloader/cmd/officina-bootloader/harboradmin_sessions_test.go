// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	adminEntryPath   = "officina/harbor/admin"
	adminSessionsKey = "handshakeSessions"
	adminMetadataLog = "openbao:POST /v1/kv/metadata/" + adminEntryPath
)

// earlierAdminSessions is n admin sessions, ten minutes apart, as the
// earlier handshake image recorded them: RFC 3339 times.
func earlierAdminSessions(n int) string {
	last := time.Date(2026, 10, 31, 11, 0, 0, 0, time.UTC)
	list := make([]string, n)
	for i := range list {
		list[i] = last.Add(-time.Duration(n-1-i) * 10 * time.Minute).Format(time.RFC3339)
	}
	return strings.Join(list, ",")
}

// withAdminEntry gives the lab's secret store the registry admin password's
// entry with n recorded sessions, and makes the lab's jobs record their
// session as the earlier handshake image does: one more RFC 3339 time, at
// most 50, written with the whole metadata whatever its size. The secret
// store refuses a value over 512 bytes, and the job then fails.
func (r *installedRegistry) withAdminEntry(n int) {
	r.api.mu.Lock()
	r.api.kv[adminEntryPath] = map[string]any{"password": "canary"}
	r.api.meta[adminEntryPath] = map[string]any{"custom_metadata": map[string]any{
		"rotatedAt": "2026-10-31T11:00:05Z", "issuedAt": "2026-10-30T08:00:00Z", adminSessionsKey: earlierAdminSessions(n),
	}}
	r.api.mu.Unlock()
	sessions := 0
	r.session = func() bool {
		r.api.mu.Lock()
		defer r.api.mu.Unlock()
		custom, _ := r.api.meta[adminEntryPath]["custom_metadata"].(map[string]any)
		value, _ := custom[adminSessionsKey].(string)
		var list []string
		for _, s := range strings.Split(value, ",") {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
				list = append(list, t.UTC().Format(time.RFC3339))
			}
		}
		sessions++
		list = append(list, time.Date(2026, 10, 31, 12, sessions, 0, 0, time.UTC).Format(time.RFC3339))
		if len(list) > 50 {
			list = list[len(list)-50:]
		}
		if value = strings.Join(list, ","); len(value) > 512 {
			return false
		}
		custom[adminSessionsKey] = value
		return true
	}
}

func (r *installedRegistry) adminMetadata() map[string]string {
	r.api.mu.Lock()
	defer r.api.mu.Unlock()
	out := map[string]string{}
	custom, _ := r.api.meta[adminEntryPath]["custom_metadata"].(map[string]any)
	for k, v := range custom {
		out[k], _ = v.(string)
	}
	return out
}

func (r *installedRegistry) adminMetadataWrites() int {
	n := 0
	for _, e := range r.log.all() {
		if e == adminMetadataLog {
			n++
		}
	}
	return n
}

// An installed lab whose list of admin sessions is full, and whose jobs
// still run the earlier handshake image, can be upgraded: before each job
// that signs in to the registry as admin (the issue of the one-time
// password and its rotation) the deployer makes room for that job's
// session, with its own secret store identity. Without that the issue job
// fails, the stage never promotes the image that carries the repair, and
// the lab stays as it is.
func TestStage3RegistryAdminOnALabWithAFullSessionList(t *testing.T) {
	r := newInstalledRegistry(t)
	r.withAdminEntry(24)
	if n := len(r.adminMetadata()[adminSessionsKey]); n != 503 {
		t.Fatalf("the list has %d bytes, want 503", n)
	}
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatalf("configure the registry: %v\n%s", reported(err), r.stderr.String())
	}
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatalf("promote: %v\n%s", reported(err), r.stderr.String())
	}
	if len(r.issues) != 1 || len(r.rotates) != 1 || len(r.promoted) != 1 {
		t.Fatalf("%d issue jobs, %d rotation jobs, %d promotions; want one each", len(r.issues), len(r.rotates), len(r.promoted))
	}
	if got := r.registryPassword(); got != rotatedAfterUse {
		t.Error("the one-time password was not rotated")
	}
	md := r.adminMetadata()
	if len(md) != 3 || md["rotatedAt"] != "2026-10-31T11:00:05Z" || md["issuedAt"] != "2026-10-30T08:00:00Z" {
		t.Errorf("the entry's other metadata changed: %v", md)
	}
	// Two sessions were dropped and the two of this run's jobs added.
	all := strings.Split(earlierAdminSessions(24), ",")
	want := strings.Join(append(slices.Clone(all[2:]), "2026-10-31T12:01:00Z", "2026-10-31T12:02:00Z"), ",")
	if md[adminSessionsKey] != want {
		t.Errorf("sessions\n got %q\nwant %q", md[adminSessionsKey], want)
	}
	if n := r.adminMetadataWrites(); n != 2 {
		t.Errorf("%d writes of the entry's metadata by the deployer, want one before each of its two jobs", n)
	}
	events := r.log.all()
	first, issue := slices.Index(events, adminMetadataLog), r.log.first("job:issue")
	last, rotate := 0, r.log.first("job:rotate")
	for i, e := range events {
		if e == adminMetadataLog {
			last = i
		}
	}
	if first < 0 || first > issue || last < issue || last > rotate {
		t.Errorf("order: metadata writes at %d and %d, issue job at %d, rotation job at %d", first, last, issue, rotate)
	}
	// The deployer's own identity: its role's token, never another one.
	r.api.mu.Lock()
	for _, tok := range r.api.tokens {
		if tok != deployerToken {
			t.Error("a secret store request without the deployer's token")
		}
	}
	if len(r.api.kvReads) != 0 {
		t.Errorf("the deployer read values: %v", r.api.kvReads)
	}
	r.api.mu.Unlock()
	if logged := r.stderr.String(); !strings.Contains(logged, "admin session") {
		t.Errorf("the stage did not say that it made room for an admin session:\n%s", logged)
	}
	r.requireNoPassword()
}

// A lab whose list has room is left as it is: the deployer reads the
// entry's metadata and writes nothing.
func TestStage3RegistryAdminLeavesAHealthySessionList(t *testing.T) {
	r := newInstalledRegistry(t)
	r.withAdminEntry(3)
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatalf("configure the registry: %v", reported(err))
	}
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatalf("promote: %v", reported(err))
	}
	if n := r.adminMetadataWrites(); n != 0 {
		t.Errorf("%d writes of a healthy entry's metadata", n)
	}
	want := earlierAdminSessions(3) + ",2026-10-31T12:01:00Z,2026-10-31T12:02:00Z"
	if got := r.adminMetadata()[adminSessionsKey]; got != want {
		t.Errorf("sessions %q, want %q", got, want)
	}
}

// Room is made before every issue and before the rotation, after the wait
// for the lab's own jobs. A failure to make room is reported and does not
// keep the job from starting: the job itself tells whether it could record
// its session.
func TestRegistryAdminMakesRoomBeforeEachOfItsJobs(t *testing.T) {
	l := newAccountLab()
	var order []string
	roomErr := errors.New("secret store unreachable")
	l.a.makeRoom = func(context.Context) error {
		order = append(order, "room")
		return roomErr
	}
	l.issue = func(n int) (string, error) {
		order = append(order, "issue")
		if n == 1 {
			return "", &issueError{err: errors.New("the issue job failed"), started: true}
		}
		l.accepts["one-time"] = true
		return "one-time", nil
	}
	l.a.rotate = func(context.Context) error {
		order = append(order, "rotate")
		return nil
	}
	ctx := context.Background()
	if _, pw, err := l.a.credentials(ctx); err != nil || pw != "one-time" {
		t.Fatalf("credentials: %v", err)
	}
	if err := l.a.close(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"room", "issue", "room", "issue", "room", "rotate"}; !slices.Equal(order, want) {
		t.Errorf("order %v, want %v", order, want)
	}
}

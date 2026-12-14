// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

const (
	adminEntry  = "officina/harbor/admin"
	sessionsKey = "handshakeSessions"
)

var sessionsNow = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

// earlierSessions is n admin sessions, ten minutes apart, the last one at
// last, as the earlier handshake image recorded them: RFC 3339 times.
func earlierSessions(last time.Time, n int) string {
	list := make([]string, n)
	for i := range list {
		list[i] = last.Add(-time.Duration(n-1-i) * 10 * time.Minute).UTC().Format(time.RFC3339)
	}
	return strings.Join(list, ",")
}

// adminLab is an OpenBao with the registry admin password's entry and the
// deployer's client.
type adminLab struct {
	t   *testing.T
	bao *fakeBao
	c   *openbao.Client
}

func newAdminLab(t *testing.T, custom map[string]string) *adminLab {
	t.Helper()
	l := &adminLab{t: t, bao: newFakeBao(t)}
	l.bao.addToken("bootloader-token")
	l.c = openbao.NewClient(l.bao.srv.URL, l.bao.srv.Client())
	l.c.SetToken("bootloader-token")
	ctx := context.Background()
	if err := l.c.CreateKV(ctx, adminEntry, map[string]any{"password": "canary-harbor-admin-0013"}); err != nil {
		t.Fatal(err)
	}
	if custom != nil {
		if err := l.c.SetKVCustomMetadata(ctx, adminEntry, custom); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func (l *adminLab) custom() map[string]string {
	l.bao.mu.Lock()
	defer l.bao.mu.Unlock()
	out := map[string]string{}
	for k, v := range l.bao.kv[adminEntry].Custom {
		out[k], _ = v.(string)
	}
	return out
}

func (l *adminLab) versions() int {
	l.bao.mu.Lock()
	defer l.bao.mu.Unlock()
	return len(l.bao.kv[adminEntry].Versions)
}

// earlierImageSession does what the earlier handshake image does when it
// signs in to the registry as admin: it reads the recorded sessions (RFC
// 3339 only), adds one, keeps 50 and writes the entry's whole custom
// metadata, without looking at its size. It returns OpenBao's status.
func (l *adminLab) earlierImageSession(at time.Time) int {
	l.t.Helper()
	md := l.custom()
	var list []string
	for _, s := range strings.Split(md[sessionsKey], ",") {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
			list = append(list, t.UTC().Format(time.RFC3339))
		}
	}
	list = append(list, at.UTC().Format(time.RFC3339))
	if len(list) > 50 {
		list = list[len(list)-50:]
	}
	md[sessionsKey] = strings.Join(list, ",")
	body, _ := json.Marshal(map[string]any{"custom_metadata": md})
	req, _ := http.NewRequest(http.MethodPost, l.bao.srv.URL+"/v1/kv/metadata/"+adminEntry, bytes.NewReader(body))
	req.Header.Set("X-Vault-Token", "bootloader-token")
	resp, err := l.bao.srv.Client().Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// A lab whose list of admin sessions is as long as OpenBao accepts (24 RFC
// 3339 times, 503 bytes) cannot record another session with the earlier
// handshake image. The deployer drops the oldest session, so that one more
// fits, keeps the list in the form that image reads and keeps every other
// key; no new version of the password is written. This holds for every
// further session of the run.
func TestMakeRoomForAdminSessionRepairsAFullList(t *testing.T) {
	full := earlierSessions(sessionsNow, 24)
	if len(full) != 503 {
		t.Fatalf("the list has %d bytes, want 503", len(full))
	}
	before := map[string]string{"rotatedAt": "2026-11-24T12:00:05Z", "issuedAt": "2026-11-20T08:00:00Z", sessionsKey: full}
	l := newAdminLab(t, maps.Clone(before))
	if got := l.earlierImageSession(sessionsNow.Add(time.Minute)); got != http.StatusBadRequest {
		t.Fatalf("the earlier image's session on a full list: status %d, want 400", got)
	}
	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		at := sessionsNow.Add(time.Duration(i) * 10 * time.Minute)
		dropped, err := l.c.MakeRoomForAdminSession(ctx)
		if err != nil || dropped != 1 {
			t.Fatalf("session %d: dropped %d, err %v; want one dropped", i, dropped, err)
		}
		got := l.custom()
		if want := earlierSessions(at.Add(-10*time.Minute), 23); got[sessionsKey] != want {
			t.Fatalf("session %d: list\n got %q\nwant %q", i, got[sessionsKey], want)
		}
		if len(got) != 3 || got["rotatedAt"] != before["rotatedAt"] || got["issuedAt"] != before["issuedAt"] {
			t.Fatalf("session %d: the other metadata changed: %v", i, got)
		}
		if status := l.earlierImageSession(at); status >= 300 {
			t.Fatalf("session %d: the earlier image's session after the repair: status %d", i, status)
		}
		if got := l.custom()[sessionsKey]; got != earlierSessions(at, 24) {
			t.Fatalf("session %d: after the earlier image's session: %q", i, got)
		}
	}
	if n := l.versions(); n != 1 {
		t.Errorf("%d versions of the password, want the first only", n)
	}
}

// An entry that has room for one more session of the earlier image is left
// as it is: nothing is written. That includes a list the current image
// wrote (Unix seconds, which it shortens itself), a list with unreadable
// items, an entry without a list and a lab without the entry.
func TestMakeRoomForAdminSessionLeavesAHealthyEntry(t *testing.T) {
	unix := make([]string, 46)
	for i := range unix {
		unix[i] = strconv.FormatInt(sessionsNow.Add(time.Duration(i-45)*10*time.Minute).Unix(), 10)
	}
	cases := map[string]map[string]string{
		"23 sessions":      {"rotatedAt": "2026-11-24T12:00:05Z", sessionsKey: earlierSessions(sessionsNow, 23)},
		"one session":      {sessionsKey: earlierSessions(sessionsNow, 1)},
		"unix seconds":     {"rotatedAt": "2026-11-24T12:00:05Z", sessionsKey: strings.Join(unix, ",")},
		"unreadable items": {sessionsKey: "not-a-time,," + earlierSessions(sessionsNow, 23)},
		"no list":          {"rotatedAt": "2026-11-24T12:00:05Z"},
		"no metadata":      nil,
	}
	for name, custom := range cases {
		t.Run(name, func(t *testing.T) {
			l := newAdminLab(t, maps.Clone(custom))
			writes := len(l.bao.writes())
			dropped, err := l.c.MakeRoomForAdminSession(context.Background())
			if err != nil || dropped != 0 {
				t.Errorf("dropped %d, err %v", dropped, err)
			}
			if n := len(l.bao.writes()); n != writes {
				t.Errorf("%d write(s) to a healthy entry", n-writes)
			}
			if got := l.custom(); !maps.Equal(got, custom) {
				t.Errorf("metadata changed: %v", got)
			}
		})
	}
	t.Run("no entry", func(t *testing.T) {
		b := newFakeBao(t)
		b.addToken("bootloader-token")
		c := openbao.NewClient(b.srv.URL, b.srv.Client())
		c.SetToken("bootloader-token")
		if dropped, err := c.MakeRoomForAdminSession(context.Background()); err != nil || dropped != 0 || len(b.writes()) != 0 {
			t.Errorf("dropped %d, err %v, writes %d", dropped, err, len(b.writes()))
		}
	})
}

// A list longer than one more session allows keeps its newest 23 readable
// sessions, written as UTC times; unreadable items leave with the repair.
func TestMakeRoomForAdminSessionKeepsTheNewest(t *testing.T) {
	// An unreadable item and 24 sessions, the oldest with a numeric zone:
	// 510 bytes.
	zone := time.FixedZone("", 3600)
	var list []string
	for i := range 24 {
		at := sessionsNow.Add(time.Duration(i-23) * 10 * time.Minute)
		if i == 0 {
			list = append(list, at.In(zone).Format(time.RFC3339))
			continue
		}
		list = append(list, at.Format(time.RFC3339))
	}
	value := "x," + strings.Join(list, ",")
	l := newAdminLab(t, map[string]string{sessionsKey: value})
	dropped, err := l.c.MakeRoomForAdminSession(context.Background())
	if err != nil || dropped != 1 {
		t.Fatalf("dropped %d, err %v", dropped, err)
	}
	if got, want := l.custom()[sessionsKey], earlierSessions(sessionsNow, 23); got != want {
		t.Errorf("list\n got %q\nwant %q", got, want)
	}
}

// The repair reads and writes the entry's metadata only, which the
// deployer's policy allows; it cannot read the password. A refusal of
// OpenBao is reported with the entry's path.
func TestMakeRoomForAdminSessionNeedsOnlyTheMetadata(t *testing.T) {
	p := openbao.Policies()["officina-bootloader"]
	for _, capability := range []string{"read", "update"} {
		if !policyAllows(p, "kv/metadata/"+adminEntry, capability) {
			t.Errorf("the deployer's policy does not allow %s on kv/metadata/%s", capability, adminEntry)
		}
	}
	if policyAllows(p, "kv/data/"+adminEntry, "read") {
		t.Error("the deployer's policy allows reading the admin password")
	}
	l := newAdminLab(t, map[string]string{sessionsKey: earlierSessions(sessionsNow, 24)})
	before := len(l.bao.reqs())
	if _, err := l.c.MakeRoomForAdminSession(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, r := range l.bao.reqs()[before:] {
		if r.Path != "kv/metadata/"+adminEntry {
			t.Errorf("request outside the entry's metadata: %s %s", r.Method, r.Path)
		}
	}
	l.c.SetToken("no-such-token")
	if _, err := l.c.MakeRoomForAdminSession(context.Background()); err == nil || !strings.Contains(err.Error(), "kv/metadata/"+adminEntry) {
		t.Errorf("error %v, want OpenBao's refusal with the entry's path", err)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// adminSessionsKey is the custom metadata key of the registry admin
// password's entry in which the handshake records its admin sessions.
const adminSessionsKey = "handshakeSessions"

// earlierSessionLength is one session as the handshake image before the
// current one records it: an RFC 3339 time in UTC.
const earlierSessionLength = len("2006-01-02T15:04:05Z")

// earlierSessionsThatFit is how many such sessions, comma-separated, fit in
// one custom metadata value: 24.
const earlierSessionsThatFit = (maxCustomMetadataValueLength + 1) / (earlierSessionLength + 1)

// MakeRoomForAdminSession makes sure that the lab's job that signs in to
// the registry as admin next can record its session with the admin
// password's entry, and returns how many recorded sessions it dropped.
//
// The handshake image before the current one adds an RFC 3339 time to the
// list at every session and writes it whatever its length; OpenBao refuses
// the value once it holds 25. A lab in that state cannot issue the one-time
// admin password that brings the current image, which shortens the list
// itself. So when the list holds as many sessions of that form as fit, the
// oldest leave until one more fits, and the list stays in the form that
// image reads. Every other key is kept, no version of the password is
// written, and its value is never read. A list with room, a list in the
// current image's form and a lab without the entry are left alone.
func (c *Client) MakeRoomForAdminSession(ctx context.Context) (int, error) {
	_, metaPath, _ := kvPaths(harborAdminPath)
	var r struct {
		Data struct {
			Custom map[string]string `json:"custom_metadata"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, metaPath, nil, &r); err != nil {
		if IsNotFound(err) {
			return 0, nil
		}
		return 0, err
	}
	// The sessions that image reads; it drops every other item itself.
	var sessions []string
	for _, s := range strings.Split(r.Data.Custom[adminSessionsKey], ",") {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
			sessions = append(sessions, t.UTC().Format(time.RFC3339))
		}
	}
	dropped := len(sessions) + 1 - earlierSessionsThatFit
	if dropped <= 0 {
		return 0, nil
	}
	custom := make(map[string]string, len(r.Data.Custom))
	for k, v := range r.Data.Custom {
		custom[k] = v
	}
	custom[adminSessionsKey] = strings.Join(sessions[dropped:], ",")
	if err := c.SetKVCustomMetadata(ctx, harborAdminPath, custom); err != nil {
		return 0, err
	}
	return dropped, nil
}

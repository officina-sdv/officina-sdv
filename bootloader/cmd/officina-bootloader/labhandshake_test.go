// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

// The stages and stage 3's plan inputs read the lab's lock, which carries a
// test lab's conformance.handshakeImage as its officina-handshake entry.
func TestLabLockCarriesTheTestHandshakeImage(t *testing.T) {
	saved := componentLock
	t.Cleanup(func() { componentLock = saved })
	componentLock = repoLock
	cfg := &config.Config{Conformance: config.Conformance{Enabled: true,
		HandshakeImage: "127.0.0.1:5077/officina-sdv/officina-handshake@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}
	l, err := labLock(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := l.Component("officina-handshake"); !ok || c.Digest != "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Errorf("officina-handshake entry %+v %t", c, ok)
	}
}

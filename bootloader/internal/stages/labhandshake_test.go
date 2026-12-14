// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const testHandshakeImage = "127.0.0.1:5077/officina-sdv/officina-handshake@sha256:" +
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// A test lab's conformance.handshakeImage becomes the run's lock entry
// officina-handshake while the component lock has none: the image is then
// mirrored to the path the handshake jobs use, scanned and signed like any
// locked image, and its digest goes to the GitOps waves. The lock file
// itself is not changed.
func TestLabLockPinsTheTestHandshakeImage(t *testing.T) {
	l := addonLock(t)
	if _, ok := l.Component("officina-handshake"); ok {
		t.Fatal("the fixture lock has officina-handshake")
	}
	before := len(l.Components)
	cfg := &config.Config{Conformance: config.Conformance{Enabled: true, HandshakeImage: testHandshakeImage}}
	got, err := stages.LabLock(l, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Components) != before {
		t.Error("the loaded lock was changed")
	}
	c, ok := got.Component("officina-handshake")
	if !ok {
		t.Fatal("no officina-handshake entry in the run's lock")
	}
	if c.Kind != lock.KindImage || c.Source != "127.0.0.1:5077/officina-sdv/officina-handshake" ||
		c.Digest != "sha256:"+strings.Repeat("a", 64) || c.Stage == lock.StageDeployer || c.Stage == lock.StageConformance {
		t.Errorf("entry %+v", c)
	}
	if p, err := lock.MirrorPath(c.Source); err != nil || p != "officina-sdv/officina-handshake" {
		t.Errorf("mirror path %q %v, want the path of the handshake jobs' image", p, err)
	}
	if !strings.Contains(strings.ToLower(c.Notes), "test-only") {
		t.Errorf("notes %q do not say test-only", c.Notes)
	}

	// Without the setting the lock is the loaded one.
	if same, err := stages.LabLock(l, &config.Config{Conformance: config.Conformance{Enabled: true}}); err != nil || same != l {
		t.Errorf("without conformance.handshakeImage: %p %v, want the loaded lock", same, err)
	}

	// A released image in the lock wins: the setting is refused.
	withRelease := *got
	if _, err := stages.LabLock(&withRelease, cfg); err == nil || !strings.Contains(err.Error(), "conformance.handshakeImage") {
		t.Errorf("lock with officina-handshake: %v, want a refusal naming conformance.handshakeImage", err)
	}
}

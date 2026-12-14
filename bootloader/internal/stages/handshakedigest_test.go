// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// The handshake image digest of the root application comes from the lock
// entry officina-handshake, never from a hand-set value: empty while the
// image is not released, the locked digest once it is.
func TestHandshakeDigestComesFromTheLock(t *testing.T) {
	l := repoLockFile(t)
	if _, released := l.Component("officina-handshake"); !released {
		v, err := stages.Stage3Inputs(labConfig(), l, stages.Stage3Files{}, stages.Stage3Options{Signed: true})
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := v["handshake_image_digest"]; !ok || d != "" {
			t.Errorf("unreleased handshake: handshake_image_digest %v (set %v), want empty", d, ok)
		}
	}
	const digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	released := &lock.Lock{Components: append(append([]lock.Component{}, l.Components...), lock.Component{
		Name: "officina-handshake", Kind: "image", Version: "0.1.0", Source: "ghcr.io/officina-sdv/officina-handshake",
		Digest: digest, Licence: "Apache-2.0", Stage: "gitops",
	})}
	v, err := stages.Stage3Inputs(labConfig(), released, stages.Stage3Files{}, stages.Stage3Options{Signed: true})
	if err != nil {
		t.Fatal(err)
	}
	if v["handshake_image_digest"] != digest {
		t.Errorf("handshake_image_digest %v, want the locked digest", v["handshake_image_digest"])
	}
	tf, err := os.ReadFile("../../tofu/stage3-foundation/root-app.tf")
	if err != nil || !strings.Contains(string(tf), "handshake     = { image = { digest = var.handshake_image_digest, path = var.handshake_image_path } }") {
		t.Errorf("the root application does not pass the handshake digest: %v", err)
	}
}

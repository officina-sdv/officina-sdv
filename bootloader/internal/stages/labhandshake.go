// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"fmt"
	"slices"
	"strings"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

// handshakeStage is the stage of the released officina-handshake image.
const handshakeStage = "gitops"

// LabLock returns the lock a lab's run uses: the loaded lock, or, on a test
// lab whose conformance.handshakeImage pins a test-only image, a copy with
// that image as its officina-handshake entry, so it is mirrored, scanned,
// signed and passed to the GitOps waves like a locked image. The loaded
// lock is never changed. A lock that already pins officina-handshake wins:
// the setting is then refused.
func LabLock(l *lock.Lock, cfg *config.Config) (*lock.Lock, error) {
	ref := cfg.Conformance.HandshakeImage
	if ref == "" {
		return l, nil
	}
	if !cfg.Conformance.Enabled {
		return nil, fmt.Errorf("conformance.handshakeImage is allowed only on test labs")
	}
	if _, ok := l.Component(handshakeImage); ok {
		return nil, fmt.Errorf("the component lock pins %s; remove conformance.handshakeImage", handshakeImage)
	}
	source, digest, ok := strings.Cut(ref, "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") {
		return nil, fmt.Errorf("conformance.handshakeImage %q does not name an image by digest", ref)
	}
	if _, err := lock.MirrorPath(source); err != nil {
		return nil, fmt.Errorf("conformance.handshakeImage: %w", err)
	}
	out := *l
	out.Components = append(slices.Clone(l.Components), lock.Component{
		Name:    handshakeImage,
		Kind:    lock.KindImage,
		Version: "test-only",
		Source:  source,
		Digest:  digest,
		Licence: "Apache-2.0",
		Stage:   handshakeStage,
		Notes:   "Test-only local build pinned by the lab's conformance.handshakeImage; not a released image.",
	})
	return &out, nil
}

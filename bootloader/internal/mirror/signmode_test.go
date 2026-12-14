// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// The locked cosign 3.1.4 refuses --registry-referrers-mode=oci-1-1 unless
// COSIGN_EXPERIMENTAL=1, which the signer never sets. The signer signs as
// the admission-policy tests do: with the offline signing configuration
// and no referrers mode.
func TestSignerUsesNoExperimentalReferrersMode(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "cosign")
	// Behaves as cosign 3.1.4 does for the referrers mode.
	script := "#!/bin/sh\n" +
		"for a in \"$@\"; do case \"$a\" in --registry-referrers-mode=oci-1-1) " +
		"[ \"$COSIGN_EXPERIMENTAL\" = 1 ] || { echo 'Error: in order to use mode \"oci-1-1\", you must set COSIGN_EXPERIMENTAL=1' >&2; exit 1; };; esac; done\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { //nolint:gosec // test script
		t.Fatal(err)
	}
	s := mirror.CosignSigner{
		Binary: bin, OpenBaoAddr: "https://openbao.openbao.svc:8200",
		Token:   func(context.Context) (string, error) { return "bootloader-token", nil },
		Robot:   &mirror.Robot{Name: "robot$officina-mirror+run1", Secret: "s3cret"},
		WorkDir: t.TempDir(),
	}
	ref := "harbor.lab.example/officina-mirror/library/debian@sha256:aa"
	for _, recursive := range []bool{false, true} {
		if err := s.Sign(context.Background(), ref, mirror.SignOptions{Key: mirror.SigningKeyURI, Recursive: recursive}); err != nil {
			t.Errorf("sign (recursive %v): %v", recursive, err)
		}
	}
}

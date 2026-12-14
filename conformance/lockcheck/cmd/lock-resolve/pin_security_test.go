// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
)

// TestPinSecuritySnapshot: pin records the security archive snapshot next to
// the main archive snapshot, only when both are pinned and of the same date.
func TestPinSecuritySnapshot(t *testing.T) {
	const main = "https://snapshot.debian.org/archive/debian/20261015T000000Z/"
	cases := []struct {
		name, security string
		withMain, ok   bool
	}{
		{"same date", "https://snapshot.debian.org/archive/debian-security/20261015T081500Z/", true, true},
		{"other date", "https://snapshot.debian.org/archive/debian-security/20261016T000000Z/", true, false},
		{"live mirror", "https://security.debian.org/debian-security/", true, false},
		{"main archive as security", main, true, false},
		{"without main snapshot", "https://snapshot.debian.org/archive/debian-security/20261015T000000Z/", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.addProjectImage()
			digest := "sha256:" + strings.Repeat("cd", 32)
			f.write("sbom.json", releaseSBOM(digest))
			list := "python3 3.13.5-1\nopenssh-client 1:10.0p1-7+deb13u5\n"
			f.write("bootloader/distribution-packages.txt", list)
			args := []string{"pin", "--image", "officina-handshake", "--digest", digest, "--built-from", f.head,
				"--sbom", filepath.Join(f.repo, "sbom.json"), "--base-image", "distroless-static",
				"--security-snapshot", c.security}
			if c.withMain {
				args = append(args, "--distribution-snapshot", main, "--package-list", "bootloader/distribution-packages.txt")
			}
			code, out := f.run(args...)
			if c.ok != (code == 0) {
				t.Fatalf("exit %d, want ok=%v\n%s", code, c.ok, out)
			}
			d, raw := f.lock()
			ds, _ := d.entry("officina-handshake")["distributionSnapshot"].(map[string]any)
			if !c.ok {
				if ds != nil {
					t.Errorf("refused pin changed the lock: %v", ds)
				}
				return
			}
			if ds["url"] != main || ds["securityUrl"] != c.security {
				t.Errorf("distributionSnapshot: %v", ds)
			}
			if err := schemas.ValidateYAML("components-lock", raw); err != nil {
				t.Errorf("lock does not match the schema: %v", err)
			}
		})
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pin-deployer fills the release notes page named after the v-prefixed tag,
// replacing its line that starts with "Deployer image:".
func TestPinDeployerFillsTheTaggedReleaseNotes(t *testing.T) {
	e := newEnv(t)
	e.write("docs/release-notes/v0.1.0.md", "# Officina SDV v0.1.0\n\nDeployer image: not published yet\n\nMore text.\n")
	e.git("add", "-A")
	e.git("commit", "-q", "-s", "-m", "Release notes draft")
	for _, s := range []string{"release-images.sh", "pin-images.sh", "release-deployer.sh", "pin-deployer.sh"} {
		if code, out := e.run(s); code != 0 {
			t.Fatalf("%s: exit %d\n%s", s, code, out)
		}
	}
	ref := e.vars["OFFICINA_REGISTRY"] + "/officina-bootloader@" + e.releaseFile("deployer.env")["officina-bootloader"]
	notes, err := os.ReadFile(filepath.Join(e.repo, "docs/release-notes/v0.1.0.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(notes), "Deployer image: `"+ref+"`") || strings.Contains(string(notes), "not published yet") ||
		!strings.Contains(string(notes), "More text.") {
		t.Errorf("release notes:\n%s", notes)
	}
	if _, err := os.Stat(filepath.Join(e.repo, "docs/release-notes/0.1.0.md")); err == nil {
		t.Error("pin-deployer wrote a second page without the v prefix")
	}
}

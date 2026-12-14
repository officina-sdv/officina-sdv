// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The release notes tell the reader where the release public key is only as
// a consequence of the release being published: while the key is not at the
// repository root, no sentence says without a condition that it is there or
// attached to the release. A page that names a published image needs the key.
func TestReleaseNotesDoNotClaimAMissingKey(t *testing.T) {
	const key = "officina-release.pub"
	root := filepath.Join("..", "..")
	pages, err := filepath.Glob(filepath.Join(root, "docs", "release-notes", "*.md"))
	if err != nil || len(pages) == 0 {
		t.Fatalf("no release notes page: %v", err)
	}
	_, statErr := os.Stat(filepath.Join(root, key))
	keyPresent := statErr == nil

	fence := regexp.MustCompile("(?s)```.*?```")
	sentenceEnd := regexp.MustCompile(`[.:]\s+`)
	conditional := regexp.MustCompile(`^(Once|When|After) `)
	for _, page := range pages {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		published := !strings.Contains(text, "Deployer image: not published yet")
		if published && !keyPresent {
			t.Errorf("%s names a published deployer image, but %s is not at the repository root", page, key)
		}
		if keyPresent {
			continue
		}
		prose := strings.Join(strings.Fields(fence.ReplaceAllString(text, " ")), " ")
		for _, sentence := range sentenceEnd.Split(prose, -1) {
			if !strings.Contains(sentence, key) {
				continue
			}
			if !strings.Contains(sentence, "at the root") && !strings.Contains(sentence, "attached") {
				continue
			}
			if !conditional.MatchString(sentence) {
				t.Errorf("%s says without a condition where %s is, but the file is not in the repository:\n%s", page, key, sentence)
			}
		}
	}
}

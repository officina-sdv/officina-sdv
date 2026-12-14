// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

// TestRenderedArgumentAndEnvironmentImages checks image references outside
// the "image" key: in container arguments and commands (after "=" or as the
// whole item) and in environment values whose name ends with IMAGE.
func TestRenderedArgumentAndEnvironmentImages(t *testing.T) {
	cases := []struct {
		file, rule, ref string
	}{
		{"test-hook-floating", lockcheck.RuleNotByDigest, "ghcr.io/kyverno/readiness-checker:latest"},
		{"arg-image-by-tag", lockcheck.RuleNotByDigest, "quay.io/argoproj/argoexec:v4.1.6"},
		{"env-image-by-tag", lockcheck.RuleNotByDigest, "quay.io/argoproj/argo-events:v1.9.8"},
		{"arg-image-by-digest", "", ""},
		{"arg-image-not-in-lock", lockcheck.RuleNotInLock, "quay.io/argoproj/argoexec@sha256:"},
		{"env-image-not-in-lock", lockcheck.RuleNotInLock, "quay.io/argoproj/argo-events@sha256:"},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			in := input("valid", "valid")
			in.Rendered = []string{filepath.Join(td, "rendered", c.file+".yaml")}
			rep := run(t, in)
			if c.rule == "" {
				requireClean(t, rep)
				return
			}
			for _, f := range rep.Findings {
				if f.Rule == c.rule && strings.Contains(f.Message, c.ref) {
					return
				}
			}
			t.Fatalf("expected a %s finding naming %s, got %+v", c.rule, c.ref, rep.Findings)
		})
	}
}

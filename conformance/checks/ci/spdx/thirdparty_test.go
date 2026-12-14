// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package spdx_test

import (
	"strings"
	"testing"
)

// thirdParty annotates a committed upstream chart archive and an OCI
// manifest with their own licence and copyright.
const thirdParty = `
[[annotations]]
path = ["charts/platform/app/charts/dep-1.0.0.tgz", "charts/officina-sdv/chart-manifests/dep-1.0.0.json"]
precedence = "override"
SPDX-FileCopyrightText = "The Dep Authors"
SPDX-License-Identifier = "Apache-2.0"
`

// Committed upstream chart dependencies carry their upstream licence and
// copyright through an override annotation; such an annotation covers only
// those locations, and needs both a licence and a copyright.
func TestThirdPartyChartAnnotations(t *testing.T) {
	files := map[string]string{
		"charts/platform/app/charts/dep-1.0.0.tgz":           "\x1f\x8b\x08",
		"charts/officina-sdv/chart-manifests/dep-1.0.0.json": `{"schemaVersion": 2}` + "\n",
	}
	with := func(annotation string) map[string]string {
		m := map[string]string{"REUSE.toml": reuseToml + annotation}
		for p, c := range files {
			m[p] = c
		}
		return m
	}
	got := scan(t, repo(t, with(thirdParty), nil), false)
	for p := range files {
		if r, bad := got[p]; bad {
			t.Errorf("%s: annotated with its upstream licence, unexpected finding %q", p, r)
		}
	}
	for name, a := range map[string]string{
		"aggregate":    strings.Replace(thirdParty, `"override"`, `"aggregate"`, 1),
		"no licence":   strings.Replace(thirdParty, `SPDX-License-Identifier = "Apache-2.0"`, "", 1),
		"no copyright": strings.Replace(thirdParty, `SPDX-FileCopyrightText = "The Dep Authors"`, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			got := scan(t, repo(t, with(a), nil), false)
			for p := range files {
				if _, bad := got[p]; !bad {
					t.Errorf("%s: annotation with %s accepted", p, name)
				}
			}
		})
	}
	// Elsewhere an upstream annotation covers nothing.
	t.Run("other path", func(t *testing.T) {
		a := strings.Replace(thirdParty, `"charts/platform/app/charts/dep-1.0.0.tgz", `, `"src/x.go", `, 1)
		got := scan(t, repo(t, map[string]string{"REUSE.toml": reuseToml + a, "src/x.go": "package x\n"}, nil), false)
		if _, bad := got["src/x.go"]; !bad {
			t.Error("src/x.go: an upstream annotation outside the chart dependencies was accepted")
		}
	})
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"testing"

	"go.yaml.in/yaml/v3"
)

// images collects every container image a rendered object names: the value
// of each "image" key, also inside the manifests an object carries as text
// (the on-demand jobs of a ConfigMap).
func images(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if s, ok := e.(string); ok && k == "image" {
				*out = append(*out, s)
				continue
			}
			images(e, out)
		}
	case []any:
		for _, e := range x {
			images(e, out)
		}
	case string:
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(x), &doc); err == nil && doc != nil {
			images(doc, out)
		}
	}
}

// renderRootWithHandshake renders the root chart with the lab values and the
// given handshake image values.
func renderRootWithHandshake(t *testing.T, image map[string]any) []map[string]any {
	t.Helper()
	data, err := os.ReadFile("../../../../conformance/testdata/charts/lab-values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var vals map[string]any
	if err := yaml.Unmarshal(data, &vals); err != nil {
		t.Fatal(err)
	}
	vals["handshake"] = map[string]any{"image": image}
	return renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", vals)
}

// Both handshake Applications render every handshake image (the storage
// job, the client jobs, the scheduled jobs, the on-demand jobs, the break-
// glass sensor's jobs and the rotation workflow) from the mirror, the
// repository path and the digest the root application receives. A lab whose
// image is mirrored to another path than the released one gets that path
// everywhere; without a path the released image's path is used.
func TestHandshakeImagesFollowTheMirroredPath(t *testing.T) {
	const mirror = "harbor.lab1.example.org/officina-mirror"
	cases := map[string]struct {
		image map[string]any
		want  string
	}{
		"mirrored to another path": {
			map[string]any{"digest": testDigest, "path": "officina-handshake"},
			mirror + "/officina-handshake@" + testDigest,
		},
		"mirrored below another project": {
			map[string]any{"digest": testDigest, "path": "team/builds/handshake"},
			mirror + "/team/builds/handshake@" + testDigest,
		},
		"released image": {
			map[string]any{"digest": testDigest},
			mirror + "/officina-sdv/officina-handshake@" + testDigest,
		},
		"released image with an empty path": {
			map[string]any{"digest": testDigest, "path": ""},
			mirror + "/officina-sdv/officina-handshake@" + testDigest,
		},
	}
	// The least number of images each Application renders, so that an empty
	// rendering cannot pass.
	least := map[string]int{"handshake-storage": 1, "handshake": 12}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root := renderRootWithHandshake(t, c.image)
			for app, n := range least {
				_, vals := handshakeApp(t, root, app)
				docs := renderChartDocs(t, "charts/platform/handshake", app, "officina-handshake", vals)
				var got []string
				for _, d := range docs {
					images(d, &got)
				}
				if len(got) < n {
					t.Errorf("Application %s renders %d images, want at least %d", app, len(got), n)
				}
				for _, img := range got {
					if img != c.want {
						t.Errorf("Application %s renders image %s, want %s", app, img, c.want)
					}
				}
			}
		})
	}
}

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

// Every consumer of the handshake image names the repository the deployer
// mirrors it to. The root application therefore receives, next to the
// digest, the repository path of the same lock entry below the mirror
// project; the storage observer's image is that same reference. This holds
// for a test lab's image, whatever its repository path, and for a released
// image.
func TestHandshakeConsumersShareTheMirroredRepository(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	cases := map[string]struct {
		source  string
		labOnly bool
		path    string
	}{
		"test image outside a project": {"127.0.0.1:51237/officina-handshake", true, "officina-handshake"},
		"test image below a project":   {"127.0.0.1:5077/officina-sdv/officina-handshake", true, "officina-sdv/officina-handshake"},
		"test image in another tree":   {"registry.test:5000/team/builds/handshake", true, "team/builds/handshake"},
		"released image":               {"ghcr.io/officina-sdv/officina-handshake", false, "officina-sdv/officina-handshake"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := existingClusterConfig(t)
			cfg.PoC.CephAuthWarningReadiness.Enabled = true
			l := repoLockFile(t)
			if _, pinned := l.Component("officina-handshake"); pinned {
				t.Skip("the component lock pins officina-handshake")
			}
			if c.labOnly {
				cfg.Conformance.HandshakeImage = c.source + "@" + digest
				var err error
				if l, err = stages.LabLock(l, cfg); err != nil {
					t.Fatal(err)
				}
			} else {
				l = &lock.Lock{Components: append(append([]lock.Component{}, l.Components...), lock.Component{
					Name: "officina-handshake", Kind: lock.KindImage, Version: "0.1.0", Source: c.source,
					Digest: digest, Licence: "Apache-2.0", Stage: "gitops",
				})}
			}
			v, err := stages.Stage3Inputs(cfg, l, stages.Stage3Files{}, stages.Stage3Options{Signed: true})
			if err != nil {
				t.Fatal(err)
			}
			entry, _ := l.Component("officina-handshake")
			mirrored, err := entry.MirrorRef(cfg.Lab.DNSZone)
			if err != nil {
				t.Fatal(err)
			}
			path, _ := v["handshake_image_path"].(string)
			if path != c.path {
				t.Errorf("handshake_image_path %q, want %q", path, c.path)
			}
			// What the handshake chart builds from the mirror, the path and
			// the digest it receives.
			chart := stages.MirrorHost(cfg) + "/" + lock.MirrorProject + "/" + path + "@" + v["handshake_image_digest"].(string)
			if chart != mirrored {
				t.Errorf("the handshake jobs would use %s, the deployer mirrors %s", chart, mirrored)
			}
			r, _ := v["ceph_readiness"].(map[string]any)
			if r["producerImage"] != mirrored {
				t.Errorf("the storage observer uses %v, the deployer mirrors %s", r["producerImage"], mirrored)
			}
		})
	}

	// Without a handshake image there is no path: the chart keeps its default.
	l := repoLockFile(t)
	if _, pinned := l.Component("officina-handshake"); !pinned {
		v, err := stages.Stage3Inputs(labConfig(), l, stages.Stage3Files{}, stages.Stage3Options{Signed: true})
		if err != nil {
			t.Fatal(err)
		}
		if p, ok := v["handshake_image_path"]; !ok || p != "" {
			t.Errorf("unreleased handshake: handshake_image_path %v (set %v), want empty", p, ok)
		}
	}

	// The foundation module declares the input and hands it to the root
	// application together with the digest.
	for file, want := range map[string]string{
		"variables.tf": `variable "handshake_image_path"`,
		"root-app.tf":  "handshake     = { image = { digest = var.handshake_image_digest, path = var.handshake_image_path } }",
	} {
		data, err := os.ReadFile("../../tofu/stage3-foundation/" + file)
		if err != nil || !strings.Contains(string(data), want) {
			t.Errorf("%s does not carry the handshake image path (%v)", file, err)
		}
	}
}

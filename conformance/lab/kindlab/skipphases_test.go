// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// The control-plane patch replaces kind's own list of skipped kubeadm init
// phases, so it keeps kind's "preflight": kubeadm's system verification
// reads the host kernel configuration, which a kind node does not see.
func TestControlPlanePatchKeepsKindsSkippedPhases(t *testing.T) {
	e := newEnv(t, "kind-node")
	data, err := RenderConfig(e.lab)
	if err != nil {
		t.Fatal(err)
	}
	var c kindConfig
	if err := yaml.UnmarshalStrict(data, &c); err != nil {
		t.Fatal(err)
	}
	var skip []string
	for _, patch := range c.Nodes[0].KubeadmConfigPatches {
		for _, doc := range strings.Split(patch, "\n---\n") {
			var d struct {
				Kind       string   `json:"kind"`
				SkipPhases []string `json:"skipPhases"`
			}
			if err := yaml.Unmarshal([]byte(doc), &d); err != nil {
				t.Fatalf("%v\n%s", err, doc)
			}
			if d.Kind == "InitConfiguration" {
				skip = d.SkipPhases
			}
		}
	}
	slices.Sort(skip)
	if want := []string{"addon/coredns", "addon/kube-proxy", "preflight"}; !slices.Equal(skip, want) {
		t.Errorf("InitConfiguration skipPhases %v, want %v", skip, want)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestKindRequestsSignedKubeletServingCertificates(t *testing.T) {
	e := newEnv(t, "kind-node")
	data, err := RenderConfig(e.lab)
	if err != nil {
		t.Fatal(err)
	}
	var cfg kindConfig
	if err := yaml.UnmarshalStrict(data, &cfg); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, patch := range cfg.Nodes[0].KubeadmConfigPatches {
		for _, doc := range strings.Split(patch, "\n---\n") {
			var c struct {
				Kind      string `json:"kind"`
				Bootstrap bool   `json:"serverTLSBootstrap"`
				Cert      string `json:"tlsCertFile"`
				Key       string `json:"tlsPrivateKeyFile"`
			}
			if err := yaml.Unmarshal([]byte(doc), &c); err != nil {
				t.Fatal(err)
			}
			if c.Kind == "KubeletConfiguration" {
				found = true
				if !c.Bootstrap || c.Cert != "" || c.Key != "" {
					t.Fatalf("serving certificate configuration: %+v", c)
				}
			}
		}
	}
	if !found {
		t.Fatal("first control-plane node has no cluster-wide serving certificate bootstrap configuration")
	}
}

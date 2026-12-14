// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	yamlv3 "go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// copyTree copies the add-on fixtures, so a test can add files to them.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		data, err := os.ReadFile(p) //nolint:gosec // a fixture of the test
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// An add-on's chart may create objects in a namespace that the add-on's
// own plain manifests create (Cilium's Gateway TLS roles in cilium-secrets).
// kubectl applies a stream in order, so on a cluster without the namespace
// those objects would fail: every Namespace of an add-on comes first.
func TestRenderedAddonCreatesItsNamespacesFirst(t *testing.T) {
	dir := t.TempDir()
	copyTree(t, addonsDir, dir)
	role := "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: cilium-gateway-secrets\n  namespace: cilium-secrets\nrules: []\n"
	if err := os.WriteFile(filepath.Join(dir, "cilium", "chart", "templates", "secrets-role.yaml"), []byte(role), 0o600); err != nil {
		t.Fatal(err)
	}
	ns := "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: cilium-secrets\n"
	if err := os.WriteFile(filepath.Join(dir, "cilium", "cilium-secrets.yaml"), []byte(ns), 0o600); err != nil {
		t.Fatal(err)
	}
	o := addonOptions(t, "")
	o.AddonsDir = dir
	addons, err := stages.RenderAddons(o)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	manifest := byName(t, addons)["cilium"].Manifest

	type doc struct {
		Kind     string `yaml:"kind"`
		Metadata struct {
			Name      string `yaml:"name"`
			Namespace string `yaml:"namespace"`
		} `yaml:"metadata"`
	}
	var kinds []string
	nsAt, roleAt := -1, -1
	dec := yamlv3.NewDecoder(bytes.NewReader(manifest))
	for i := 0; ; {
		var d doc
		err := dec.Decode(&d)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("rendered manifest: %v", err)
		}
		if d.Kind == "" {
			continue
		}
		switch {
		case d.Kind == "Namespace" && d.Metadata.Name == "cilium-secrets":
			nsAt = i
		case d.Kind == "Role" && d.Metadata.Namespace == "cilium-secrets":
			roleAt = i
		}
		kinds = append(kinds, d.Kind)
		i++
	}
	if nsAt < 0 || roleAt < 0 {
		t.Fatalf("documents %v lack the namespace or the role", kinds)
	}
	if nsAt > roleAt {
		t.Errorf("documents %v: the Namespace cilium-secrets comes after the Role in it", kinds)
	}
	for _, a := range addons {
		if len(manifestImages(t, a.Manifest)) == 0 && a.Name != "gateway-api-crds" {
			t.Errorf("%s: no images after reordering", a.Name)
		}
	}
}

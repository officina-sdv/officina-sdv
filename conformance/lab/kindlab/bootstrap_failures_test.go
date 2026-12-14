// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"
)

func TestStorageCleanupStopsOnAPIFailure(t *testing.T) {
	resources := []string{"storageclasses", "namespaces", "clusterrolebindings", "clusterroles"}
	names := []string{"standard", "local-path-storage", "local-path-provisioner-bind", "local-path-provisioner-role"}
	for i, resource := range resources {
		t.Run(resource, func(t *testing.T) {
			kube := fake.NewClientset()
			denied := apierrors.NewForbidden(schema.GroupResource{Resource: resource}, names[i], errors.New("fixture denial"))
			kube.PrependReactor("delete", resource, func(ktesting.Action) (bool, runtime.Object, error) { return true, nil, denied })
			runner := Runner{Lab: &Lab{Kind: Settings{Kubeconfig: "synthetic-only"}}, NewKube: func(path string) (kubernetes.Interface, error) {
				if path != "synthetic-only" {
					t.Fatalf("wrong client config %q", path)
				}
				return kube, nil
			}}
			err := runner.removeKindStorage(context.Background())
			if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), names[i]) {
				t.Fatalf("cleanup lost failure identity: %v", err)
			}
			actions := kube.Actions()
			if len(actions) != i+1 {
				t.Fatalf("cleanup continued after failure: %#v", actions)
			}
			for j, a := range actions {
				del, ok := a.(ktesting.DeleteAction)
				if !ok || del.GetName() != names[j] || a.GetResource().Resource != resources[j] {
					t.Fatalf("wrong cleanup target: %#v", a)
				}
			}
		})
	}
	for _, hasFactory := range []bool{false, true} {
		runner := Runner{Lab: &Lab{}}
		if hasFactory {
			runner.NewKube = func(string) (kubernetes.Interface, error) { return nil, errors.New("fixture client unavailable") }
		}
		if err := runner.removeKindStorage(context.Background()); err == nil {
			t.Fatal("cleanup without a client succeeded")
		}
	}
}

func TestKindLabRejectsInvalidBootstrapInputs(t *testing.T) {
	base := Lab{Name: "fixture", DNSZone: "fixture.invalid", Target: "kind", Kind: Settings{Cluster: "fixture", NodeImage: "kind-node", StateDir: "/synthetic/state", Kubeconfig: "/synthetic/config", LabCA: "/synthetic/ca"}}
	for _, tc := range []string{"valid", "missing file", "malformed", "missing name", "relative state", "unknown field"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "lab.yaml")
			lab := base
			want := ""
			switch tc {
			case "missing name":
				lab.Name = ""
				want = "name"
			case "relative state":
				lab.Kind.StateDir = "relative/state"
				want = "kind.stateDir must be an absolute path"
			case "missing file":
				want = "no such file"
			case "malformed":
				want = "yaml"
			case "unknown field":
				want = "unknownBootstrapField"
			}
			data, err := yaml.Marshal(lab)
			if err != nil {
				t.Fatal(err)
			}
			if tc == "malformed" {
				data = []byte("kind: [broken")
			}
			if tc == "unknown field" {
				data = append(data, []byte("unknownBootstrapField: true\n")...)
			}
			if tc != "missing file" {
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := LoadLab(path)
			if want == "" {
				if err != nil || got == nil || !slices.Equal(got.Nodes(), []string{"fixture-control-plane", "fixture-worker", "fixture-worker2"}) {
					t.Fatalf("valid bootstrap config: %+v %v", got, err)
				}
			} else if err == nil || got != nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("expected %q, got %+v %v", want, got, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			wantFiles := 1
			if tc == "missing file" {
				wantFiles = 0
			}
			if len(entries) != wantFiles {
				t.Fatal("loading configuration wrote extra files")
			}
		})
	}
}

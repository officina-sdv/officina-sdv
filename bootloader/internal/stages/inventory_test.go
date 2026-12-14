// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	yamlv3 "go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const (
	labelInstalledBy = "officina-sdv.github.io/installed-by"
	labelStage       = "officina-sdv.github.io/stage"
	labelComponent   = "officina-sdv.github.io/component"
)

const mixedManifest = `apiVersion: v1
kind: ServiceAccount
metadata:
  name: harbor
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: harbor-core
  labels:
    app: harbor
spec:
  selector:
    matchLabels:
      app: harbor
  template:
    metadata:
      labels:
        app: harbor
    spec:
      containers:
        - name: core
          image: goharbor/harbor-core@sha256:00
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: harbor-database
spec:
  template:
    spec:
      containers: []
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: agent
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: officina-sdv
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: harbor-core
`

type object struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name   string            `yaml:"name"`
		Labels map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Spec struct {
		Template struct {
			Metadata struct {
				Labels map[string]string `yaml:"labels"`
			} `yaml:"metadata"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

func objects(t *testing.T, manifest []byte) []object {
	t.Helper()
	dec := yamlv3.NewDecoder(bytes.NewReader(manifest))
	var out []object
	for {
		var o object
		err := dec.Decode(&o)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if o.Kind != "" {
			out = append(out, o)
		}
	}
}

func TestInventoryLabels(t *testing.T) {
	out, err := stages.InventoryLabels([]byte(mixedManifest), "stage3", "harbor")
	if err != nil {
		t.Fatal(err)
	}
	objs := objects(t, out)
	if len(objs) != 6 {
		t.Fatalf("%d documents, want 6", len(objs))
	}
	labelled := map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true, "Application": true}
	for _, o := range objs {
		l := o.Metadata.Labels
		has := l[labelInstalledBy] == "officina-bootloader" && l[labelStage] == "stage3" && l[labelComponent] == "harbor"
		if labelled[o.Kind] != has {
			t.Errorf("%s %s: labels %v", o.Kind, o.Metadata.Name, l)
		}
		if _, ok := o.Spec.Template.Metadata.Labels[labelInstalledBy]; ok {
			t.Errorf("%s %s: the pod template got the inventory label", o.Kind, o.Metadata.Name)
		}
		if o.Kind == "Deployment" && l["app"] != "harbor" {
			t.Errorf("the Deployment lost its own label: %v", l)
		}
	}
}

func TestPostRenderChain(t *testing.T) {
	fn, err := stages.PostRenderChain([]string{"openbao-unseal", "inventory:stage3:openbao"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := fn([]byte(openBaoRendered))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "/openbao/unseal") {
		t.Error("the chain did not add the unseal volume")
	}
	for _, o := range objects(t, out) {
		if o.Kind == "StatefulSet" && o.Metadata.Labels[labelComponent] != "openbao" {
			t.Errorf("StatefulSet labels %v", o.Metadata.Labels)
		}
	}
	for _, bad := range [][]string{nil, {"unknown"}, {"inventory:stage3"}, {"inventory:stage9:openbao"}, {"inventory:stage3:"}} {
		if _, err := stages.PostRenderChain(bad); err == nil {
			t.Errorf("chain %v accepted", bad)
		}
	}
}

func TestAddonsCarryInventoryLabels(t *testing.T) {
	addons, err := stages.RenderAddons(addonOptions(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range addons {
		for _, o := range objects(t, a.Manifest) {
			switch o.Kind {
			case "Deployment", "DaemonSet", "StatefulSet":
			default:
				continue
			}
			l := o.Metadata.Labels
			if l[labelInstalledBy] != "officina-bootloader" || l[labelStage] != "stage1" || l[labelComponent] != a.Name {
				t.Errorf("add-on %s: %s %s labels %v", a.Name, o.Kind, o.Metadata.Name, l)
			}
			seen[a.Name] = true
		}
	}
	for _, name := range []string{"cilium", "coredns", "metrics-server"} {
		if !seen[name] {
			t.Errorf("add-on %s rendered no workload", name)
		}
	}
}

var helmReleaseRE = regexp.MustCompile(`(?ms)^resource "helm_release" "([a-z_]+)" \{\n(.*?)^\}`)

// workloadReleases are the helm_release resources of stages 2 and 3 that
// install workloads, with their stage and component.
var workloadReleases = map[string][2]string{
	"cert_manager":     {"stage2", "cert-manager"},
	"openbao":          {"stage3", "openbao"},
	"harbor":           {"stage3", "harbor"},
	"external_secrets": {"stage3", "external-secrets"},
	"argocd":           {"stage3", "argocd"},
	"sweeper":          {"stage3", "officina-sweeper"},
}

// otherReleases install no workload.
var otherReleases = map[string]bool{
	"issuer": true, "gateway": true, "openbao_route": true, "harbor_route": true, "argocd_route": true, "root_app": true,
	"harbor_tls": true, // certificates, the lab CA and backend TLS policies, no workload
}

func TestStageModulesLabelWorkloads(t *testing.T) {
	tofu := filepath.Join("..", "..", "tofu")
	found := map[string]bool{}
	for _, dir := range []string{"stage2-cluster-infra", "stage3-foundation"} {
		files, err := filepath.Glob(filepath.Join(tofu, dir, "*.tf"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			data, err := os.ReadFile(f) //nolint:gosec // the repository's own modules
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range helmReleaseRE.FindAllStringSubmatch(string(data), -1) {
				name, body := m[1], m[2]
				found[name] = true
				want, ok := workloadReleases[name]
				if !ok {
					if !otherReleases[name] {
						t.Errorf("%s: helm_release %s is not classified", f, name)
					}
					continue
				}
				if !strings.Contains(body, "binary_path = var.postrender_binary") ||
					!strings.Contains(body, `"inventory:`+want[0]+`:`+want[1]+`"`) {
					t.Errorf("%s: helm_release %s does not run the inventory post-renderer for %s/%s", f, name, want[0], want[1])
				}
			}
		}
		vars, err := os.ReadFile(filepath.Join(tofu, dir, "variables.tf")) //nolint:gosec // the repository's own modules
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(vars), `variable "postrender_binary"`) {
			t.Errorf("%s has no postrender_binary input", dir)
		}
	}
	for name := range workloadReleases {
		if !found[name] {
			t.Errorf("helm_release %s not found", name)
		}
	}

	v, err := stages.Stage2Inputs(labConfig(), repoLockFile(t), stages.ModuleFiles{ChartArchives: "/c", LocalPathManifest: "/m", PostRender: "/bin/officina-bootloader"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if v["postrender_binary"] != "/bin/officina-bootloader" {
		t.Errorf("stage-2 postrender_binary = %v", v["postrender_binary"])
	}

	main, err := os.ReadFile(filepath.Join(tofu, "stage2-cluster-infra", "main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	dep := regexp.MustCompile(`(?ms)^resource "kubernetes_deployment_v1" "local_path" \{\n  metadata \{\n(.*?)\n  \}`).FindStringSubmatch(string(main))
	if dep == nil {
		t.Fatal("local-path Deployment metadata not found")
	}
	for _, want := range []string{
		`"officina-sdv.github.io/installed-by" = "officina-bootloader"`,
		`"officina-sdv.github.io/stage"        = local.stage`,
		`"officina-sdv.github.io/component"    = "local-path-provisioner"`,
	} {
		if !strings.Contains(dep[1], want) {
			t.Errorf("local-path Deployment metadata lacks %s", want)
		}
	}

	root, err := os.ReadFile(filepath.Join(tofu, "stage3-foundation", "charts", "root-app", "templates", "root.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	app := string(root)[strings.Index(string(root), "kind: Application"):]
	for _, want := range []string{
		labelInstalledBy + ": officina-bootloader", labelStage + ": stage3", labelComponent + ": officina-sdv",
	} {
		if !strings.Contains(app, want) {
			t.Errorf("root Application lacks %s", want)
		}
	}
}

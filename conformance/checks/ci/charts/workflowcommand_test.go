// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// shippedDocs renders every platform chart as its Application does, with a
// released handshake image, and returns every object they ship; an object
// without a namespace gets the one it is rendered into.
func shippedDocs(t *testing.T) []map[string]any {
	t.Helper()
	data, err := os.ReadFile("../../../../conformance/testdata/charts/lab-values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var vals map[string]any
	if err := yaml.Unmarshal(data, &vals); err != nil {
		t.Fatal(err)
	}
	vals["handshake"] = map[string]any{"image": map[string]any{"digest": testDigest}}
	// One render per Application of a platform chart; a chart no
	// Application deploys is rendered once with its own values.
	type render struct {
		path, release, namespace string
		values                   map[string]any
	}
	var renders []render
	deployed := map[string]bool{}
	for _, app := range docsOfKind(renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", vals), "Application") {
		path, _ := dig(app, "spec", "source", "path").(string)
		if !strings.HasPrefix(path, "charts/platform/") {
			continue
		}
		name, _ := dig(app, "metadata", "name").(string)
		ns, _ := dig(app, "spec", "destination", "namespace").(string)
		appVals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
		renders = append(renders, render{path, name, ns, appVals})
		deployed[path] = true
	}
	dirs, err := os.ReadDir("../../../../charts/platform")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if path := "charts/platform/" + d.Name(); d.IsDir() && !deployed[path] {
			renders = append(renders, render{path, d.Name(), "default", map[string]any{}})
		}
	}
	var docs []map[string]any
	for _, r := range renders {
		for _, d := range renderChartDocs(t, r.path, r.release, r.namespace, r.values) {
			if md := anyMap(d["metadata"]); md != nil && md["namespace"] == nil {
				md["namespace"] = r.namespace
			}
			docs = append(docs, d)
		}
	}
	return docs
}

// shippedWorkflows returns the specification of every workflow the platform
// charts render, by "<kind>/<name>" (a CronWorkflow's workflowSpec).
func shippedWorkflows(t *testing.T) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, d := range shippedDocs(t) {
		if spec := workflowSpec(d); spec != nil {
			out[fmt.Sprintf("%v/%v", d["kind"], dig(d, "metadata", "name"))] = spec
		}
	}
	return out
}

// workflowSpec returns the workflow specification of a rendered workflow
// object (a CronWorkflow's workflowSpec), nil for any other object.
func workflowSpec(d map[string]any) map[string]any {
	var spec map[string]any
	switch d["kind"] {
	case "WorkflowTemplate", "ClusterWorkflowTemplate", "Workflow":
		spec, _ = d["spec"].(map[string]any)
	case "CronWorkflow":
		spec, _ = dig(d, "spec", "workflowSpec").(map[string]any)
	}
	return spec
}

// workflowContainers returns every container a workflow specification
// starts, by "<template>/<container>".
func workflowContainers(spec map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	add := func(tpl any, kind string, c any) {
		if m, _ := c.(map[string]any); m != nil {
			out[fmt.Sprintf("%v/%s/%v", tpl, kind, m["name"])] = m
		}
	}
	for _, t := range anyList(spec["templates"]) {
		tpl, _ := t.(map[string]any)
		add(tpl["name"], "container", tpl["container"])
		add(tpl["name"], "script", tpl["script"])
		for _, c := range anyList(dig(tpl, "containerSet", "containers")) {
			add(tpl["name"], "containerSet", c)
		}
		for _, kind := range []string{"initContainers", "sidecars"} {
			for _, c := range anyList(tpl[kind]) {
				add(tpl["name"], kind, c)
			}
		}
	}
	return out
}

// The workflow controller starts a container through its executor and
// needs the container's command for that. Without an explicit command it
// reads the image's configuration from the registry, which the controller's
// namespace cannot reach, and the step then never starts. Every container
// of every workflow the platform ships names its command.
func TestEveryShippedWorkflowContainerNamesItsCommand(t *testing.T) {
	wfs := shippedWorkflows(t)
	for _, want := range []string{"WorkflowTemplate/officina-secret-rotation", "CronWorkflow/officina-secret-rotation", "WorkflowTemplate/smoke-hello"} {
		if _, ok := wfs[want]; !ok {
			t.Errorf("the platform charts do not render %s; found %d workflow objects", want, len(wfs))
		}
	}
	containers := 0
	for name, spec := range wfs {
		for where, c := range workflowContainers(spec) {
			containers++
			if len(strs(c["command"])) == 0 {
				t.Errorf("%s: %s has no explicit command (image %v)", name, where, c["image"])
			}
		}
	}
	if containers < 2 {
		t.Errorf("%d workflow containers checked, want the rotation step and the smoke step at least", containers)
	}
}

// The rotation step's command is the entrypoint of the handshake image, so
// the step runs what the image would run by itself.
func TestSecretRotationStepRunsTheImageEntrypoint(t *testing.T) {
	data, err := os.ReadFile("../../../../cmd/officina-handshake/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ENTRYPOINT (\[.*\])$`).FindSubmatch(data)
	if m == nil {
		t.Fatal("the handshake image has no ENTRYPOINT in exec form")
	}
	var entrypoint []string
	if err := json.Unmarshal(m[1], &entrypoint); err != nil || len(entrypoint) == 0 {
		t.Fatalf("ENTRYPOINT %s: %v", m[1], err)
	}
	spec := shippedWorkflows(t)["WorkflowTemplate/officina-secret-rotation"]
	cs := workflowContainers(spec)
	if len(cs) != 1 {
		t.Fatalf("%d containers in the rotation template, want 1", len(cs))
	}
	for where, c := range cs {
		if got := strs(c["command"]); !slices.Equal(got, entrypoint) {
			t.Errorf("%s command %v, want the image's entrypoint %v", where, got, entrypoint)
		}
		if a := strs(c["args"]); len(a) == 0 || a[0] != "rotate-secrets" {
			t.Errorf("%s args %v, want rotate-secrets first", where, a)
		}
	}
}

// A rotation whose step cannot start, or that hangs, ends as failed: the
// workflow has a deadline, shorter than the hour the deployer waits for it.
func TestSecretRotationWorkflowHasADeadline(t *testing.T) {
	spec := shippedWorkflows(t)["WorkflowTemplate/officina-secret-rotation"]
	d, ok := spec["activeDeadlineSeconds"].(int)
	if !ok || d <= 0 || d >= 3600 {
		t.Errorf("activeDeadlineSeconds %v, want a deadline below 3600 seconds", spec["activeDeadlineSeconds"])
	}
}

// The sso job signs in to the identity provider with the handshake's own
// client; on the first run that client does not exist, and the job creates
// it with the temporary administrator the identity provider's operator
// keeps in one Secret. The handshake may read exactly that Secret in the
// identity provider's namespace, and the job is told to read that one.
func TestSSOJobMayReadTheTemporaryAdministrator(t *testing.T) {
	docs, _ := renderClients(t)
	const ns, secret = "keycloak", "keycloak-initial-admin"
	sso := args(podSpec(t, named(docs, "Job", "officina-handshake-sso")))
	if !slices.Contains(sso, "--temp-admin-secret="+ns+"/"+secret) {
		t.Errorf("sso job args %v do not name the temporary administrator's Secret %s/%s", sso, ns, secret)
	}
	var granted [][]string
	for _, rb := range docsOfKind(docs, "RoleBinding") {
		if dig(rb, "metadata", "namespace") != ns {
			continue
		}
		subjects := anyList(rb["subjects"])
		if len(subjects) != 1 {
			continue
		}
		s, _ := subjects[0].(map[string]any)
		if s["kind"] != "ServiceAccount" || s["name"] != "officina-handshake" || s["namespace"] != "officina-handshake" {
			continue
		}
		if dig(rb, "roleRef", "kind") != "Role" {
			t.Errorf("RoleBinding %v binds a %v", dig(rb, "metadata", "name"), dig(rb, "roleRef", "kind"))
			continue
		}
		var role map[string]any
		for _, r := range docsOfKind(docs, "Role") {
			if dig(r, "metadata", "namespace") == ns && dig(r, "metadata", "name") == dig(rb, "roleRef", "name") {
				role = r
			}
		}
		if role == nil {
			t.Errorf("RoleBinding %v has no Role in %s", dig(rb, "metadata", "name"), ns)
			continue
		}
		for _, r := range anyList(role["rules"]) {
			m, _ := r.(map[string]any)
			granted = append(granted, []string{
				strings.Join(strs(m["apiGroups"]), ","), strings.Join(strs(m["resources"]), ","),
				strings.Join(strs(m["resourceNames"]), ","), strings.Join(strs(m["verbs"]), ","),
			})
		}
	}
	want := [][]string{{"", "secrets", secret, "get"}}
	if !slices.EqualFunc(granted, want, func(a, b []string) bool { return slices.Equal(a, b) }) {
		t.Errorf("officina-handshake may %v in %s (apiGroups, resources, resourceNames, verbs), want exactly %v", granted, ns, want)
	}
}

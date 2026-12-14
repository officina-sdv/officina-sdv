// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// controllerConfig returns the workflow controller's configuration as the
// Application argo-workflows renders it.
func controllerConfig(t *testing.T) map[string]any {
	t.Helper()
	for _, cm := range docsOfKind(renderApplications(t, nil)["argo-workflows"], "ConfigMap") {
		raw, _ := dig(cm, "data", "config").(string)
		if !strings.Contains(raw, "workflowDefaults") {
			continue
		}
		var cfg map[string]any
		if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("ConfigMap %v: %v", dig(cm, "metadata", "name"), err)
		}
		return cfg
	}
	t.Fatal("the Application argo-workflows renders no controller configuration with workflow defaults")
	return nil
}

// workflowDefaults returns the workflow defaults the workflow controller
// applies to every workflow.
func workflowDefaults(t *testing.T) map[string]any {
	t.Helper()
	spec, _ := dig(controllerConfig(t), "workflowDefaults", "spec").(map[string]any)
	if spec == nil {
		t.Fatal("the controller configuration has no workflowDefaults.spec")
	}
	return spec
}

// mergeByName merges two lists of named objects as a strategic merge patch
// with the merge key name does: an entry of first replaces the entry of
// second with the same name.
func mergeByName(first, second []any) []any {
	out := append([]any{}, first...)
	for _, e := range second {
		name := anyMap(e)["name"]
		if !slices.ContainsFunc(out, func(o any) bool { return anyMap(o)["name"] == name }) {
			out = append(out, e)
		}
	}
	return out
}

// firstString returns the first non-empty string among vs.
func firstString(vs ...any) string {
	for _, v := range vs {
		if s, _ := v.(string); s != "" {
			return s
		}
	}
	return ""
}

// podSpecPatch parses a pod spec patch ("" gives an empty patch).
func podSpecPatch(t *testing.T, where, raw string) map[string]any {
	t.Helper()
	p := map[string]any{}
	if raw == "" {
		return p
	}
	if err := yaml.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("%s: pod spec patch: %v", where, err)
	}
	return p
}

// workflowPod is what a workflow step's pod holds, by name: its volumes and
// the volumes each of its containers mounts.
type workflowPod struct {
	volumes map[string]map[string]any
	mounts  map[string][]map[string]any // container -> mounts
}

// workflowPods builds the pods the workflow controller starts for the
// container-like steps of a workflow, as the locked workflow controller
// does:
//
//   - the workflow's specification is joined with its WorkflowTemplate and
//     then with the controller's workflow defaults; the volume lists are
//     merged by name, any other field set by the workflow wins (so a
//     workflow's own podSpecPatch replaces the defaults' one);
//   - a pod receives only the volumes its step's containers mount (main,
//     init containers and sidecars), looked up in the step's own volumes and
//     then in the joined workflow volumes;
//   - the workflow's podSpecPatch, then the step's, is applied to the pod as
//     a strategic merge patch: volumes merge by name, containers by name.
func workflowPods(t *testing.T, name string, spec, ref, defaults map[string]any) map[string]workflowPod {
	t.Helper()
	if ref == nil {
		ref = map[string]any{}
	}
	volumes := mergeByName(mergeByName(anyList(spec["volumes"]), anyList(ref["volumes"])), anyList(defaults["volumes"]))
	wfPatch := firstString(spec["podSpecPatch"], ref["podSpecPatch"], defaults["podSpecPatch"])
	templates := anyList(spec["templates"])
	if len(templates) == 0 {
		templates = anyList(ref["templates"])
	}
	pods := map[string]workflowPod{}
	for _, tp := range templates {
		tpl := anyMap(tp)
		if tpl["container"] == nil && tpl["script"] == nil && tpl["containerSet"] == nil {
			continue
		}
		where := fmt.Sprintf("%s template %v", name, tpl["name"])
		pod := workflowPod{volumes: map[string]map[string]any{}, mounts: map[string][]map[string]any{}}
		addMounts := func(container string, ms []any) {
			for _, m := range ms {
				pod.mounts[container] = append(pod.mounts[container], anyMap(m))
			}
		}
		addMounts("main", anyList(dig(tpl, "container", "volumeMounts")))
		addMounts("main", anyList(dig(tpl, "script", "volumeMounts")))
		addMounts("main", anyList(dig(tpl, "containerSet", "volumeMounts")))
		for _, c := range anyList(dig(tpl, "containerSet", "containers")) {
			addMounts(fmt.Sprint(anyMap(c)["name"]), anyList(anyMap(c)["volumeMounts"]))
		}
		for _, kind := range []string{"initContainers", "sidecars"} {
			for _, c := range anyList(tpl[kind]) {
				addMounts(fmt.Sprint(anyMap(c)["name"]), anyList(anyMap(c)["volumeMounts"]))
			}
		}
		// The volumes the step's containers mount.
		lookup := mergeByName(anyList(tpl["volumes"]), volumes)
		for _, ms := range pod.mounts {
			for _, m := range ms {
				for _, v := range lookup {
					if anyMap(v)["name"] == m["name"] {
						pod.volumes[fmt.Sprint(m["name"])] = anyMap(v)
					}
				}
			}
		}
		// The pod spec patches.
		for _, raw := range []string{wfPatch, firstString(tpl["podSpecPatch"])} {
			p := podSpecPatch(t, where, raw)
			for _, v := range anyList(p["volumes"]) {
				pod.volumes[fmt.Sprint(anyMap(v)["name"])] = anyMap(v)
			}
			for _, kind := range []string{"initContainers", "containers"} {
				for _, c := range anyList(p[kind]) {
					addMounts(fmt.Sprint(anyMap(c)["name"]), anyList(anyMap(c)["volumeMounts"]))
				}
			}
		}
		pods[fmt.Sprint(tpl["name"])] = pod
	}
	return pods
}

// shippedWorkflowPods returns the pods of every workflow the platform ships,
// by "<kind>/<name>/<template>", with the controller's workflow defaults.
func shippedWorkflowPods(t *testing.T) map[string]workflowPod {
	t.Helper()
	defaults := workflowDefaults(t)
	wfs := shippedWorkflows(t)
	out := map[string]workflowPod{}
	for name, spec := range wfs {
		var ref map[string]any
		if r, _ := dig(spec, "workflowTemplateRef", "name").(string); r != "" {
			ref = wfs["WorkflowTemplate/"+r]
			if ref == nil {
				t.Errorf("%s runs the WorkflowTemplate %s, which no platform chart renders", name, r)
				continue
			}
		}
		for tpl, pod := range workflowPods(t, name, spec, ref, defaults) {
			out[name+"/"+tpl] = pod
		}
	}
	return out
}

// Every volume a workflow pod's container mounts is a volume of that pod;
// otherwise the API server rejects the pod and the step never starts. This
// holds for the mounts the controller's workflow defaults add to every pod
// as well, whether or not a workflow declares volumes of its own.
func TestEveryWorkflowPodMountsOnlyItsOwnVolumes(t *testing.T) {
	pods := shippedWorkflowPods(t)
	for _, want := range []string{"WorkflowTemplate/officina-secret-rotation/rotate", "CronWorkflow/officina-secret-rotation/rotate", "WorkflowTemplate/smoke-hello/hello"} {
		if _, ok := pods[want]; !ok {
			t.Errorf("no workflow pod %s; found %d", want, len(pods))
		}
	}
	names := make([]string, 0, len(pods))
	for name := range pods {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		pod := pods[name]
		for container, ms := range pod.mounts {
			for _, m := range ms {
				if _, ok := pod.volumes[fmt.Sprint(m["name"])]; !ok {
					t.Errorf("%s: container %s mounts the volume %v, which the pod does not have (volumes %v)", name, container, m["name"], volumeNames(pod.volumes))
				}
			}
		}
	}
}

// The init and wait containers of every workflow pod read and write the
// workflow's artefacts with a projected token of the pod's service account
// for the S3 store's token service; the executor's environment names the
// file the token is in.
func TestEveryWorkflowPodGetsTheArtefactToken(t *testing.T) {
	var tokenFile string
	for _, e := range anyList(dig(controllerConfig(t), "executor", "env")) {
		if anyMap(e)["name"] == "AWS_WEB_IDENTITY_TOKEN_FILE" {
			tokenFile, _ = anyMap(e)["value"].(string)
		}
	}
	if tokenFile == "" {
		t.Fatal("the controller configuration names no token file for the executor")
	}
	for name, pod := range shippedWorkflowPods(t) {
		for _, container := range []string{"init", "wait"} {
			var vol map[string]any
			for _, m := range pod.mounts[container] {
				if m["mountPath"] == path.Dir(tokenFile) {
					vol = pod.volumes[fmt.Sprint(m["name"])]
				}
			}
			if vol == nil {
				t.Errorf("%s: container %s does not mount %s from a volume of the pod", name, container, path.Dir(tokenFile))
				continue
			}
			var token map[string]any
			for _, s := range anyList(dig(vol, "projected", "sources")) {
				if tk := anyMap(anyMap(s)["serviceAccountToken"]); tk != nil {
					token = tk
				}
			}
			if token["audience"] != "sts.rgw.officina" || token["path"] != path.Base(tokenFile) {
				t.Errorf("%s: container %s mounts %v, want a projected token for sts.rgw.officina at %s", name, container, vol, path.Base(tokenFile))
			}
		}
	}
}

func volumeNames(m map[string]map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

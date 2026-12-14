// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// eventPod is the pod the Argo Events controller builds from one EventBus,
// EventSource or Sensor: the pod-level security context and the volumes the
// object sets, and the security context of every container of the pod, by
// container name. A container the object gives no template is present with
// a nil security context, because the controller then creates it without
// one.
type eventPod struct {
	what       string
	pod        map[string]any
	containers map[string]map[string]any
	volumes    []any
}

// eventPodsReadAt is the Argo Events version whose controller was read for
// the containers eventPods lists. The controller builds the pods, not the
// charts, so no rendering shows a container that a later version adds: the
// restricted level would refuse the pod while this test stayed green. When
// the locked version changes, read the pod builders of the new version (the
// JetStream installer of the EventBus, the EventSource and the Sensor
// resources), bring eventPods in line and set the version here.
const eventPodsReadAt = "v1.9.11"

// The containers this test checks are those of the locked Argo Events
// version: a version change must bring the list up to date first.
func TestEventPodContainersAreThoseOfTheLockedVersion(t *testing.T) {
	var lock struct {
		Components []struct {
			Name, Kind, Version string
			Chart               struct{ Images []string }
		}
	}
	if err := yaml.Unmarshal([]byte(readText(t, "../../../../charts/officina-sdv/components.lock.yaml")), &lock); err != nil {
		t.Fatal(err)
	}
	// The image the locked chart runs as the controller.
	image := ""
	for _, c := range lock.Components {
		if c.Name == "argo-events" && c.Kind == "chart" && len(c.Chart.Images) == 1 {
			image = c.Chart.Images[0]
		}
	}
	if image == "" {
		t.Fatal("the lock names no single image for the chart argo-events")
	}
	for _, c := range lock.Components {
		if c.Name != image {
			continue
		}
		if c.Version != eventPodsReadAt {
			t.Errorf("the lock pins Argo Events %s, but the containers of its pods were read at %s: read the pod builders of %s, update eventPods and eventPodsReadAt",
				c.Version, eventPodsReadAt, c.Version)
		}
		return
	}
	t.Fatalf("the lock has no entry %s", image)
}

// eventPods lists the pods of every EventBus, EventSource and Sensor in
// docs. The controller of the locked Argo Events version builds
//   - a JetStream EventBus pod with the containers main, reloader and
//     metrics, from spec.jetstream.containerTemplate,
//     reloaderContainerTemplate and metricsContainerTemplate, with
//     spec.jetstream.securityContext as the pod's;
//   - an EventSource and a Sensor pod with the one container main, from
//     spec.template.container, with spec.template.securityContext as the
//     pod's and spec.template.volumes added to its own.
//
// An EventBus of another kind is reported: this test does not know its pods.
func eventPods(t *testing.T, docs []map[string]any) []eventPod {
	t.Helper()
	securityContext := func(v any) map[string]any {
		sc, _ := anyMap(v)["securityContext"].(map[string]any)
		return sc
	}
	var out []eventPod
	for _, d := range docs {
		what := fmt.Sprintf("%v %v/%v", d["kind"], dig(d, "metadata", "namespace"), dig(d, "metadata", "name"))
		switch d["kind"] {
		case "EventBus":
			spec := anyMap(d["spec"])
			js, _ := spec["jetstream"].(map[string]any)
			if js == nil || len(spec) != 1 {
				t.Errorf("%s is not a JetStream EventBus only (%v); its pods are not checked", what, spec)
				continue
			}
			out = append(out, eventPod{what: what, pod: securityContext(js), containers: map[string]map[string]any{
				"main":     securityContext(js["containerTemplate"]),
				"reloader": securityContext(js["reloaderContainerTemplate"]),
				"metrics":  securityContext(js["metricsContainerTemplate"]),
			}})
		case "EventSource", "Sensor":
			tpl := anyMap(dig(d, "spec", "template"))
			out = append(out, eventPod{what: what, pod: securityContext(tpl), volumes: anyList(tpl["volumes"]),
				containers: map[string]map[string]any{"main": securityContext(tpl["container"])}})
		}
	}
	return out
}

// restrictedVolumeTypes are the volume types the restricted Pod Security
// level allows.
var restrictedVolumeTypes = []string{"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret"}

// restrictedViolations returns what the restricted Pod Security level
// refuses in a pod: per container allowPrivilegeEscalation false, every
// capability dropped (only NET_BIND_SERVICE may be added), not privileged,
// and, on the container or the pod, runAsNonRoot true, no user 0 and the
// seccomp profile RuntimeDefault or Localhost; for the pod no sysctl and
// only the allowed volume types.
func restrictedViolations(p eventPod) []string {
	var out []string
	seccompOK := func(sc map[string]any) bool {
		typ, _ := dig(sc, "seccompProfile", "type").(string)
		return typ == "RuntimeDefault" || typ == "Localhost"
	}
	if fmt.Sprint(p.pod["runAsUser"]) == "0" {
		out = append(out, "the pod runs as user 0")
	}
	if p.pod["runAsNonRoot"] == false {
		out = append(out, "the pod sets runAsNonRoot false")
	}
	if p.pod["seccompProfile"] != nil && !seccompOK(p.pod) {
		out = append(out, fmt.Sprintf("the pod's seccomp profile is %v", dig(p.pod, "seccompProfile", "type")))
	}
	if p.pod["sysctls"] != nil {
		out = append(out, "the pod sets sysctls")
	}
	for _, v := range p.volumes {
		for typ := range anyMap(v) {
			if typ != "name" && !slices.Contains(restrictedVolumeTypes, typ) {
				out = append(out, fmt.Sprintf("volume %v has the type %s", anyMap(v)["name"], typ))
			}
		}
	}
	names := make([]string, 0, len(p.containers))
	for name := range p.containers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		sc := p.containers[name]
		if sc["allowPrivilegeEscalation"] != false {
			out = append(out, fmt.Sprintf("container %s does not set allowPrivilegeEscalation false", name))
		}
		if !slices.Contains(strs(dig(sc, "capabilities", "drop")), "ALL") {
			out = append(out, fmt.Sprintf("container %s does not drop ALL capabilities", name))
		}
		for _, c := range strs(dig(sc, "capabilities", "add")) {
			if c != "NET_BIND_SERVICE" {
				out = append(out, fmt.Sprintf("container %s adds the capability %s", name, c))
			}
		}
		if sc["privileged"] == true {
			out = append(out, fmt.Sprintf("container %s is privileged", name))
		}
		if fmt.Sprint(sc["runAsUser"]) == "0" {
			out = append(out, fmt.Sprintf("container %s runs as user 0", name))
		}
		if sc["runAsNonRoot"] == false || (sc["runAsNonRoot"] != true && p.pod["runAsNonRoot"] != true) {
			out = append(out, fmt.Sprintf("container %s does not run with runAsNonRoot true", name))
		}
		if sc["seccompProfile"] != nil && !seccompOK(sc) || sc["seccompProfile"] == nil && !seccompOK(p.pod) {
			out = append(out, fmt.Sprintf("container %s has no seccomp profile RuntimeDefault or Localhost", name))
		}
	}
	return out
}

// The namespaces of the event path enforce the restricted Pod Security
// level, which refuses a pod when any one of its containers falls short.
// Every container the Argo Events controller creates for an EventBus, an
// EventSource or a Sensor of the platform therefore carries the restricted
// settings, the JetStream configuration reloader and metrics exporter
// included: an EventBus that sets only its main container is reported as
// deployed while its StatefulSet cannot create a pod.
func TestEventPodsSatisfyTheRestrictedLevel(t *testing.T) {
	kinds := map[string]int{}
	for app, docs := range renderApplications(t, nil) {
		for _, p := range eventPods(t, docs) {
			kinds[strings.Fields(p.what)[0]]++
			for _, v := range restrictedViolations(p) {
				t.Errorf("Application %s, %s: %s", app, p.what, v)
			}
		}
	}
	// An empty rendering cannot pass.
	for _, kind := range []string{"EventBus", "EventSource", "Sensor"} {
		if kinds[kind] == 0 {
			t.Errorf("the platform renders no %s", kind)
		}
	}
}

// The check itself refuses each shortfall of the restricted level.
func TestRestrictedLevelCheckRefusesEachShortfall(t *testing.T) {
	good := func() eventPod {
		return eventPod{
			pod: map[string]any{"runAsNonRoot": true, "seccompProfile": map[string]any{"type": "RuntimeDefault"}},
			containers: map[string]map[string]any{"main": {
				"allowPrivilegeEscalation": false,
				"capabilities":             map[string]any{"drop": []any{"ALL"}},
			}},
			volumes: []any{map[string]any{"name": "tmp", "emptyDir": map[string]any{}}},
		}
	}
	if v := restrictedViolations(good()); len(v) != 0 {
		t.Fatalf("a restricted pod is refused: %v", v)
	}
	cases := map[string]func(p *eventPod){
		"a container without a security context": func(p *eventPod) { p.containers["metrics"] = nil },
		"privilege escalation left open":         func(p *eventPod) { delete(p.containers["main"], "allowPrivilegeEscalation") },
		"privilege escalation allowed":           func(p *eventPod) { p.containers["main"]["allowPrivilegeEscalation"] = true },
		"capabilities kept":                      func(p *eventPod) { delete(p.containers["main"], "capabilities") },
		"one capability dropped":                 func(p *eventPod) { p.containers["main"]["capabilities"] = map[string]any{"drop": []any{"NET_RAW"}} },
		"a capability added": func(p *eventPod) {
			p.containers["main"]["capabilities"] = map[string]any{"drop": []any{"ALL"}, "add": []any{"NET_ADMIN"}}
		},
		"privileged":                   func(p *eventPod) { p.containers["main"]["privileged"] = true },
		"no runAsNonRoot":              func(p *eventPod) { delete(p.pod, "runAsNonRoot") },
		"runAsNonRoot false":           func(p *eventPod) { p.containers["main"]["runAsNonRoot"] = false },
		"user 0 in the pod":            func(p *eventPod) { p.pod["runAsUser"] = 0 },
		"user 0 in the container":      func(p *eventPod) { p.containers["main"]["runAsUser"] = 0 },
		"no seccomp profile":           func(p *eventPod) { delete(p.pod, "seccompProfile") },
		"seccomp profile Unconfined":   func(p *eventPod) { p.pod["seccompProfile"] = map[string]any{"type": "Unconfined"} },
		"container seccomp Unconfined": func(p *eventPod) { p.containers["main"]["seccompProfile"] = map[string]any{"type": "Unconfined"} },
		"sysctls":                      func(p *eventPod) { p.pod["sysctls"] = []any{map[string]any{"name": "kernel.msgmax", "value": "1"}} },
		"a hostPath volume": func(p *eventPod) {
			p.volumes = append(p.volumes, map[string]any{"name": "host", "hostPath": map[string]any{"path": "/"}})
		},
	}
	for name, change := range cases {
		p := good()
		change(&p)
		if len(restrictedViolations(p)) == 0 {
			t.Errorf("%s: not refused", name)
		}
	}
}

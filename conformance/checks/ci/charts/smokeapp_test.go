// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/netpol"
)

// smokeApp is the name of the Application of the smoke chart: smoke.audit
// starts a GitOps sync of exactly this Application.
const smokeApp = "officina-smoke"

// lockedSourceDigest returns the source and digest of an image entry of the lock.
func lockedSourceDigest(t *testing.T, name string) (string, string) {
	t.Helper()
	var lock struct {
		Components []struct{ Name, Kind, Source, Digest, Stage string }
	}
	if err := yaml.Unmarshal([]byte(readText(t, "../../../../charts/officina-sdv/components.lock.yaml")), &lock); err != nil {
		t.Fatal(err)
	}
	for _, c := range lock.Components {
		if c.Name == name && c.Kind == "image" {
			return c.Source, c.Digest
		}
	}
	t.Fatalf("the lock has no image %s", name)
	return "", ""
}

// The root renders the smoke chart as one more platform Application: same
// project, source, sync policy and lab values as the others, in the clients
// wave (after the workflow tools whose WorkflowTemplate kind it uses), into
// officina-smoke.
func TestRootRendersTheSmokeApplication(t *testing.T) {
	root := renderRootDocs(t)
	app, vals := handshakeApp(t, root, smokeApp)
	ref, _ := handshakeApp(t, root, "handshake")
	for _, path := range [][]string{
		{"metadata", "namespace"},
		{"metadata", "annotations", "argocd.argoproj.io/sync-wave"},
		{"metadata", "labels", "officina-sdv.github.io/wave"},
		{"metadata", "finalizers"},
		{"spec", "project"},
		{"spec", "source", "repoURL"},
		{"spec", "source", "targetRevision"},
		{"spec", "destination", "server"},
		{"spec", "syncPolicy", "automated"},
		{"spec", "syncPolicy", "retry"},
	} {
		if got, want := dig(app, path...), dig(ref, path...); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v as the other clients-wave Application", strings.Join(path, "."), got, want)
		}
	}
	if got := dig(app, "metadata", "annotations", "argocd.argoproj.io/sync-wave"); got != "5" {
		t.Errorf("sync wave %v, want 5 (clients)", got)
	}
	if got := dig(app, "spec", "source", "path"); got != "charts/platform/smoke" {
		t.Errorf("source path %v", got)
	}
	if got := dig(app, "spec", "destination", "namespace"); got != "officina-smoke" {
		t.Errorf("destination namespace %v", got)
	}
	for _, key := range []string{"lab", "platform", "readiness", "global"} {
		if _, ok := vals[key]; !ok {
			t.Errorf("the Application does not pass the lab values %q", key)
		}
	}
}

// renderSmoke renders the smoke chart as its Application does.
func renderSmoke(t *testing.T, change func(vals map[string]any)) []map[string]any {
	t.Helper()
	docs, ok := renderApplications(t, change)[smokeApp]
	if !ok {
		t.Fatalf("no Application %s", smokeApp)
	}
	return docs
}

// smokePods returns the pod templates of the smoke chart's Deployments and
// of its WorkflowTemplate, with every container image.
func smokePods(t *testing.T, docs []map[string]any) map[string]eventPod {
	t.Helper()
	pods := map[string]eventPod{}
	images := map[string][]string{}
	for _, d := range docs {
		what := fmt.Sprintf("%v %v", d["kind"], dig(d, "metadata", "name"))
		switch d["kind"] {
		case "Deployment":
			spec := anyMap(dig(d, "spec", "template", "spec"))
			p := eventPod{what: what, pod: anyMap(spec["securityContext"]), containers: map[string]map[string]any{}, volumes: anyList(spec["volumes"])}
			for _, c := range anyList(spec["containers"]) {
				cm := anyMap(c)
				p.containers[fmt.Sprint(cm["name"])], _ = cm["securityContext"].(map[string]any)
				images[what] = append(images[what], fmt.Sprint(cm["image"]))
			}
			pods[what] = p
		case "WorkflowTemplate":
			spec := anyMap(d["spec"])
			p := eventPod{what: what, pod: anyMap(spec["securityContext"]), containers: map[string]map[string]any{}}
			for _, tpl := range anyList(spec["templates"]) {
				c := anyMap(anyMap(tpl)["container"])
				name := fmt.Sprint(anyMap(tpl)["name"])
				p.containers[name], _ = c["securityContext"].(map[string]any)
				images[what] = append(images[what], fmt.Sprint(c["image"]))
			}
			pods[what] = p
		}
	}
	for what, imgs := range images {
		p := pods[what]
		p.what = what + " " + strings.Join(imgs, ",")
		pods[what] = p
	}
	return pods
}

// Every pod of the smoke Application runs the locked curl image from the lab
// mirror, by digest (the promotion signs it there), and meets the restricted
// Pod Security level of officina-smoke.
func TestSmokeApplicationRunsTheMirroredProbeImage(t *testing.T) {
	source, digest := lockedSourceDigest(t, "curl")
	mirror := "harbor.lab1.example.org/officina-mirror"
	want := mirror + "/" + strings.TrimPrefix(source, "docker.io/") + "@" + digest
	pods := smokePods(t, renderSmoke(t, nil))
	for _, name := range []string{"Deployment smoke-probe-server", "Deployment smoke-probe-client", "WorkflowTemplate smoke-hello"} {
		p, ok := pods[name]
		if !ok {
			t.Errorf("the smoke Application renders no %s", name)
			continue
		}
		if !strings.HasSuffix(p.what, " "+want) {
			t.Errorf("%s: images %s, want %s", name, strings.TrimPrefix(p.what, name+" "), want)
		}
		for _, v := range restrictedViolations(p) {
			t.Errorf("%s: %s", name, v)
		}
	}
}

// The chart's own default digest is the locked one, so that a rendering
// without the Application's values cannot drift from the lock either.
func TestSmokeChartDefaultProbeDigestIsLocked(t *testing.T) {
	_, digest := lockedSourceDigest(t, "curl")
	var vals struct {
		Images struct {
			Probe struct{ Path, Digest string }
		}
	}
	if err := yaml.Unmarshal([]byte(readText(t, "../../../../charts/platform/smoke/values.yaml")), &vals); err != nil {
		t.Fatal(err)
	}
	if vals.Images.Probe.Digest != digest || vals.Images.Probe.Path != "curlimages/curl" {
		t.Errorf("probe image %+v, lock digest %s", vals.Images.Probe, digest)
	}
}

// With the readiness guard enabled, the smoke Application renders its guard
// from the readiness values the root passes, like every other guarded chart.
func TestSmokeApplicationRendersItsReadinessGuard(t *testing.T) {
	cfg, err := os.ReadFile("../../../../conformance/fixtures/ceph-readiness-order/testdata/config.json")
	if err != nil {
		t.Fatal(err)
	}
	docs := renderSmoke(t, func(vals map[string]any) {
		vals["readiness"] = map[string]any{"enabled": true, "producerImage": "mirror/handshake@sha256:" + strings.Repeat("b", 64), "config": string(cfg)}
	})
	job := named(docs, "Job", smokeApp+"-ceph-guard")
	if job == nil {
		t.Fatal("the smoke Application renders no readiness guard")
	}
	if dig(job, "metadata", "annotations", "argocd.argoproj.io/hook") != "PreSync" {
		t.Error("the guard does not run before the sync")
	}
	if named(renderSmoke(t, nil), "Job", smokeApp+"-ceph-guard") != nil {
		t.Error("guard rendered with readiness disabled")
	}
}

// What smoke.netpol expects of the probes is what the smoke Application
// ships: a client pod with container "client" selected by the check's label;
// a server Service on both probe ports; only the allowed port opened, from
// the client to the server, in both directions' policies.
func TestSmokeProbesMatchTheNetpolCheck(t *testing.T) {
	docs := renderSmoke(t, nil)
	client := named(docs, "Deployment", "smoke-probe-client")
	if client == nil {
		t.Fatal("no probe client")
	}
	if dig(client, "spec", "template", "metadata", "labels", "app.kubernetes.io/name") != "smoke-probe-client" {
		t.Error("the client pod lacks the label smoke.netpol selects")
	}
	containers := anyList(dig(client, "spec", "template", "spec", "containers"))
	if len(containers) != 1 || anyMap(containers[0])["name"] != "client" {
		t.Errorf("client containers %v, smoke.netpol execs in container client", containers)
	}
	svc := named(docs, "Service", "smoke-probe-server")
	if svc == nil {
		t.Fatal("no probe server Service")
	}
	var ports []int
	for _, p := range anyList(dig(svc, "spec", "ports")) {
		ports = append(ports, intOf(anyMap(p)["port"]))
	}
	if !reflect.DeepEqual(ports, []int{netpol.AllowedPort, netpol.DeniedPort}) {
		t.Errorf("server ports %v, want %d and %d", ports, netpol.AllowedPort, netpol.DeniedPort)
	}
	ingress := named(docs, "NetworkPolicy", "smoke-probe-server-allowed")
	rules := anyList(dig(ingress, "spec", "ingress"))
	if len(rules) != 1 || !reflect.DeepEqual(rulePorts(rules[0]), []int{netpol.AllowedPort}) ||
		dig(anyMap(anyList(anyMap(rules[0])["from"])[0]), "podSelector", "matchLabels", "app.kubernetes.io/name") != "smoke-probe-client" {
		t.Errorf("server ingress %v, want the allowed port from the client only", rules)
	}
	egress := named(docs, "NetworkPolicy", "smoke-probe-client-allowed")
	toServer := 0
	for _, r := range anyList(dig(egress, "spec", "egress")) {
		to := anyMap(anyList(anyMap(r)["to"])[0])
		if dig(to, "podSelector", "matchLabels", "app.kubernetes.io/name") == "smoke-probe-server" {
			toServer++
			if !reflect.DeepEqual(rulePorts(r), []int{netpol.AllowedPort}) {
				t.Errorf("client egress to the server on %v, want the allowed port only", rulePorts(r))
			}
		}
	}
	if toServer != 1 {
		t.Errorf("client egress rules to the server: %d, want 1", toServer)
	}
}

// The probe server answers with the length of its body, so curl completes as
// soon as the body arrived, whether or not nc closes the connection after
// its input ends: an allowed flow cannot look like a timeout.
func TestProbeServerAnswerDeclaresItsLength(t *testing.T) {
	server := named(renderSmoke(t, nil), "Deployment", "smoke-probe-server")
	containers := anyList(dig(server, "spec", "template", "spec", "containers"))
	if len(containers) != 1 {
		t.Fatalf("server containers %v", containers)
	}
	script := strings.Join(strs(anyMap(containers[0])["args"]), "\n")
	const body = "officina-smoke\\n"
	if !strings.Contains(script, `\r\n\r\n`+body) {
		t.Fatalf("server script %q does not answer %q", script, body)
	}
	if want := fmt.Sprintf("Content-Length: %d\\r\\n", len("officina-smoke\n")); !strings.Contains(script, want) {
		t.Errorf("server answer lacks %q: %q", want, script)
	}
}

func rulePorts(rule any) []int {
	var out []int
	for _, p := range anyList(anyMap(rule)["ports"]) {
		out = append(out, intOf(anyMap(p)["port"]))
	}
	return out
}

func intOf(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return -1
}

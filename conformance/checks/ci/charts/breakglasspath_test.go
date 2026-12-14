// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// lockedImage returns <mirror>/<upstream path>:<version>@<digest> of a lock
// entry, as the platform runs every locked image.
func lockedImage(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../../../charts/officina-sdv/components.lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var l struct {
		Components []struct{ Name, Version, Source, Digest string } `yaml:"components"`
	}
	if err := yaml.Unmarshal(data, &l); err != nil {
		t.Fatal(err)
	}
	for _, c := range l.Components {
		if c.Name == name {
			if c.Digest == "" {
				t.Fatalf("lock entry %s has no digest", name)
			}
			path := strings.TrimPrefix(c.Source, "docker.io/")
			return "harbor.lab1.example.org/officina-mirror/" + path + ":" + c.Version + "@" + c.Digest
		}
	}
	t.Fatalf("no lock entry %s", name)
	return ""
}

// The JetStream EventBus runs only the locked NATS images from the mirror.
func TestJetStreamEventBusUsesTheLockedImages(t *testing.T) {
	root := renderRootDocs(t)
	_, vals := handshakeApp(t, root, "argo-events")
	docs := renderChartDocs(t, "charts/platform/workflows", "argo-events", "argo-events", vals)
	var cfg string
	for _, d := range docsOfKind(docs, "ConfigMap") {
		if c, ok := dig(d, "data", "controller-config.yaml").(string); ok {
			cfg = c
		}
	}
	if cfg == "" {
		t.Fatal("no Argo Events controller configuration")
	}
	for _, want := range []string{
		"natsImage: " + lockedImage(t, "nats-image"),
		"metricsExporterImage: " + lockedImage(t, "nats-metrics-exporter-image"),
		"configReloaderImage: " + lockedImage(t, "nats-config-reloader-image"),
		"version: 2.15.2",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("controller configuration lacks %q", want)
		}
	}
	if js, _ := dig(eventsControllerConfig(t), "eventBus", "jetstream", "versions").([]any); len(js) != 1 {
		t.Errorf("the controller offers JetStream versions other than the locked one:\n%s", cfg)
	}
}

// The break-glass path: the collector posts break-glass login records to a
// webhook EventSource on the JetStream EventBus in officina-system, and a
// Sensor creates the rotation and alert Jobs in officina-handshake.
func TestBreakGlassEventPath(t *testing.T) {
	root := renderRootDocs(t)
	_, avals := handshakeApp(t, root, "audit")
	adocs := renderChartDocs(t, "charts/platform/audit", "audit", "officina-audit-collector", avals)

	bus := named(adocs, "EventBus", "default")
	if bus == nil || dig(bus, "metadata", "namespace") != "officina-system" || dig(bus, "spec", "jetstream", "version") != "2.15.2" {
		t.Errorf("EventBus %v", bus)
	}
	es := named(adocs, "EventSource", "break-glass")
	if es == nil || dig(es, "metadata", "namespace") != "officina-system" {
		t.Fatalf("EventSource %v", es)
	}
	for _, ep := range []string{"harbor", "keycloak"} {
		w, _ := dig(es, "spec", "webhook", ep).(map[string]any)
		if w == nil || w["endpoint"] != "/"+ep || fmt.Sprint(w["port"]) != "12000" || w["method"] != "POST" {
			t.Errorf("webhook %s %v", ep, w)
		}
	}
	var cfg string
	for _, d := range docsOfKind(adocs, "ConfigMap") {
		if c, ok := dig(d, "data", "fluent-bit.conf").(string); ok {
			cfg += c
		}
	}
	for _, want := range []string{"Name rewrite_tag", "breakglass.harbor", "breakglass.keycloak", "Name http",
		"Host break-glass-eventsource-svc.officina-system.svc", "Port 12000", "URI /harbor", "URI /keycloak", "json_date_format iso8601"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("collector configuration lacks %q", want)
		}
	}
	egress := false
	for _, d := range docsOfKind(adocs, "NetworkPolicy") {
		for _, e := range anyList(dig(d, "spec", "egress")) {
			m := e.(map[string]any)
			if strings.Contains(fmt.Sprint(m["to"]), "kubernetes.io/metadata.name:officina-system") {
				for _, p := range anyList(m["ports"]) {
					if fmt.Sprint(p.(map[string]any)["port"]) == "12000" {
						egress = true
					}
				}
			}
		}
	}
	if !egress {
		t.Error("the collector may not reach the EventSource")
	}

	docs, _ := renderClients(t)
	sensor := named(docs, "Sensor", "break-glass")
	if sensor == nil || dig(sensor, "metadata", "namespace") != "officina-system" {
		t.Fatalf("Sensor %v", sensor)
	}
	var deps []string
	for _, d := range anyList(dig(sensor, "spec", "dependencies")) {
		m := d.(map[string]any)
		deps = append(deps, fmt.Sprint(m["name"], ":", m["eventSourceName"], "/", m["eventName"]))
	}
	slices.Sort(deps)
	if !slices.Equal(deps, []string{"harbor:break-glass/harbor", "keycloak:break-glass/keycloak"}) {
		t.Errorf("dependencies %v", deps)
	}
	jobs := map[string][]string{}
	for _, tr := range anyList(dig(sensor, "spec", "triggers")) {
		k, _ := dig(tr.(map[string]any), "template", "k8s").(map[string]any)
		if k == nil || k["operation"] != "create" {
			t.Errorf("trigger %v is not a Kubernetes create", tr)
			continue
		}
		res, _ := dig(k, "source", "resource").(map[string]any)
		if res["kind"] != "Job" || dig(res, "metadata", "namespace") != "officina-handshake" {
			t.Errorf("trigger creates %v in %v", res["kind"], dig(res, "metadata", "namespace"))
			continue
		}
		cs := anyList(dig(res, "spec", "template", "spec", "containers"))
		a := strs(cs[0].(map[string]any)["args"])
		dep := fmt.Sprint(dig(tr.(map[string]any), "template", "conditions"))
		jobs[dep] = append(jobs[dep], a[0])
	}
	for dep, want := range map[string][]string{"harbor": {"raise-break-glass-alert", "rotate-harbor-admin"}, "keycloak": {"raise-break-glass-alert", "rotate-keycloak-break-glass"}} {
		got := jobs[dep]
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("jobs on %s logins %v, want %v", dep, got, want)
		}
	}
	sa, _ := dig(sensor, "spec", "template", "serviceAccountName").(string)
	allowed := false
	for _, rb := range docsOfKind(docs, "RoleBinding") {
		subj := anyList(rb["subjects"])
		if len(subj) == 1 && dig(subj[0].(map[string]any), "name") == sa && dig(rb, "metadata", "namespace") == "officina-handshake" {
			for _, r := range docsOfKind(docs, "Role") {
				if dig(r, "metadata", "name") == dig(rb, "roleRef", "name") && dig(r, "metadata", "namespace") == "officina-handshake" {
					rules := anyList(r["rules"])
					if len(rules) == 1 && slices.Equal(strs(dig(rules[0].(map[string]any), "resources")), []string{"jobs"}) &&
						slices.Equal(strs(dig(rules[0].(map[string]any), "verbs")), []string{"create"}) {
						allowed = true
					}
				}
			}
		}
	}
	if sa == "" || !allowed {
		t.Errorf("the Sensor's service account %q may not create exactly Jobs in officina-handshake", sa)
	}
}

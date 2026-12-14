// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// eventsControllerConfig returns the controller configuration file that the
// argo-events Application renders, decoded.
func eventsControllerConfig(t *testing.T) map[string]any {
	t.Helper()
	_, vals := handshakeApp(t, renderRootDocs(t), "argo-events")
	docs := renderChartDocs(t, "charts/platform/workflows", "argo-events", "argo-events", vals)
	cm := named(docs, "ConfigMap", "argo-events-controller-manager")
	if cm == nil {
		t.Fatal("no Argo Events controller ConfigMap")
	}
	text, _ := dig(cm, "data", "controller-config.yaml").(string)
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(text), &cfg); err != nil {
		t.Fatalf("controller configuration: %v\n%s", err, text)
	}
	return cfg
}

// The Argo Events controller refuses to start unless its configuration lists
// at least one NATS Streaming version and at least one JetStream version.
// The platform runs JetStream only, so the NATS Streaming list holds a single
// entry that names no image (a bus of that kind could not start), and the
// JetStream list holds exactly the locked version, complete.
func TestEventsControllerConfigurationPassesItsValidation(t *testing.T) {
	cfg := eventsControllerConfig(t)

	stan, _ := dig(cfg, "eventBus", "nats", "versions").([]any)
	if len(stan) != 1 {
		t.Fatalf("NATS Streaming versions %v, want exactly one entry: the controller refuses an empty list", stan)
	}
	entry, _ := stan[0].(map[string]any)
	if v, _ := entry["version"].(string); v == "" {
		t.Errorf("NATS Streaming entry %v has no version name", entry)
	}
	for k, v := range entry {
		if k != "version" && v != nil && v != "" {
			t.Errorf("NATS Streaming entry names %s %v; the platform locks no NATS Streaming image", k, v)
		}
	}

	js, _ := dig(cfg, "eventBus", "jetstream", "versions").([]any)
	if len(js) != 1 {
		t.Fatalf("JetStream versions %v, want exactly the locked one", js)
	}
	jv, _ := js[0].(map[string]any)
	for _, k := range []string{"version", "natsImage", "metricsExporterImage", "configReloaderImage", "startCommand"} {
		if s, _ := jv[k].(string); s == "" {
			t.Errorf("JetStream version lacks %s: %v", k, jv)
		}
	}
	for _, k := range []string{"natsImage", "metricsExporterImage", "configReloaderImage"} {
		if s, _ := jv[k].(string); !strings.HasPrefix(s, "harbor.lab1.example.org/officina-mirror/") || !strings.Contains(s, "@sha256:") {
			t.Errorf("JetStream %s %q, want the mirrored image by digest", k, s)
		}
	}
	for _, k := range []string{"settings", "streamConfig"} {
		if s, _ := dig(cfg, "eventBus", "jetstream", k).(string); strings.TrimSpace(s) == "" {
			t.Errorf("JetStream %s is empty", k)
		}
	}
}

// The Argo Events image names no user of its own, so a pod that only sets
// runAsNonRoot is refused by the kubelet. The controller, rendered as its
// Application renders it, therefore names a numeric non-root user and group
// and keeps every restricted setting; its namespace stays restricted.
func TestEventsControllerNamesANonRootUser(t *testing.T) {
	_, vals := handshakeApp(t, renderRootDocs(t), "argo-events")
	docs := renderChartDocs(t, "charts/platform/workflows", "argo-events", "argo-events", vals)

	ns := named(docs, "Namespace", "argo-events")
	if ns == nil {
		t.Fatal("no Namespace argo-events")
	}
	if l := dig(ns, "metadata", "labels", "pod-security.kubernetes.io/enforce"); l != "restricted" {
		t.Errorf("namespace argo-events enforces %v, want restricted", l)
	}

	// By name: the same chart renders another controller manager (Kueue's).
	controller := named(docs, "Deployment", "argo-events-controller-manager")
	if controller == nil {
		t.Fatal("no Argo Events controller Deployment")
	}
	spec, _ := dig(controller, "spec", "template", "spec").(map[string]any)
	psc, _ := spec["securityContext"].(map[string]any)
	if psc["runAsNonRoot"] != true || dig(psc, "seccompProfile", "type") != "RuntimeDefault" {
		t.Errorf("pod security context %v is not restricted", psc)
	}
	for _, k := range []string{"runAsUser", "runAsGroup"} {
		if id, ok := psc[k].(int); !ok || id <= 0 {
			t.Errorf("pod security context %s is %v, want a numeric non-root id", k, psc[k])
		}
	}
	cs, _ := spec["containers"].([]any)
	if len(cs) == 0 {
		t.Fatal("the controller has no container")
	}
	for _, c := range cs {
		cm, _ := c.(map[string]any)
		sc, _ := cm["securityContext"].(map[string]any)
		if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true || !slices.Equal(strs(dig(sc, "capabilities", "drop")), []string{"ALL"}) {
			t.Errorf("container %v security context %v is not restricted", cm["name"], sc)
		}
		if v, set := sc["runAsNonRoot"]; set && v != true {
			t.Errorf("container %v sets runAsNonRoot %v", cm["name"], v)
		}
		if v, set := sc["runAsUser"]; set {
			if id, ok := v.(int); !ok || id <= 0 {
				t.Errorf("container %v sets runAsUser %v", cm["name"], v)
			}
		}
		if img, _ := cm["image"].(string); !strings.Contains(img, "/argoproj/argo-events:") || !strings.Contains(img, "@sha256:") {
			t.Errorf("container %v image %q, want the mirrored image by digest", cm["name"], img)
		}
	}
}

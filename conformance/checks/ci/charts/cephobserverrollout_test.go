// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
)

// observerConfigAnnotation is the pod template annotation that carries the
// digest of the observer's configuration.
const observerConfigAnnotation = "officina-sdv.github.io/readiness-config"

func observerDocs(t *testing.T, config string) []map[string]any {
	t.Helper()
	vals := map[string]any{"readiness": map[string]any{
		"enabled": true, "producerImage": "mirror/handshake@sha256:" + strings.Repeat("b", 64), "config": config,
		"metadata": map[string]any{"officina-sdv.github.io/readiness-policy": strings.Repeat("a", 64), "officina-sdv.github.io/readiness-store": "officina", "officina-sdv.github.io/readiness-osds": "3"},
	}}
	return renderChartDocs(t, "charts/platform/object-store", "object-store", "rook-ceph-operator", vals)
}

func observerConfigs(t *testing.T) (current, next string) {
	t.Helper()
	b, err := os.ReadFile("../../../../conformance/fixtures/ceph-readiness-order/testdata/config.json")
	if err != nil {
		t.Fatal(err)
	}
	current = string(b)
	next = strings.Replace(current, strings.Repeat("a", 40), strings.Repeat("d", 40), 1)
	if next == current {
		t.Fatal("fixture carries no revision to change")
	}
	return current, next
}

// The observer reads its configuration once, when it starts. Its pod template
// must therefore carry the digest of that configuration, so that a new
// revision or policy replaces the running observer; otherwise the cluster's
// desired policy moves on while the observer keeps publishing for the old one.
func TestCephObserverRestartsOnConfigurationChange(t *testing.T) {
	current, next := observerConfigs(t)
	digests := map[string]string{}
	for _, config := range []string{current, next, current} {
		docs := observerDocs(t, config)
		data, _ := dig(named(docs, "ConfigMap", "officina-readiness"), "data", "config.json").(string)
		if data != config {
			t.Fatalf("observer configuration differs from the supplied one: %q", data)
		}
		sum := sha256.Sum256([]byte(data))
		got, _ := dig(named(docs, "Deployment", "officina-readiness"), "spec", "template", "metadata", "annotations", observerConfigAnnotation).(string)
		if got != hex.EncodeToString(sum[:]) {
			t.Fatalf("pod template annotation %s = %q, want the SHA-256 of the mounted configuration", observerConfigAnnotation, got)
		}
		if previous, ok := digests[config]; ok && previous != got {
			t.Fatal("the same configuration rendered two pod templates")
		}
		digests[config] = got
	}
	if digests[current] == digests[next] {
		t.Fatal("a new revision does not change the observer's pod template")
	}
}

// The cluster's health needs an observation for its desired policy. The
// observer and its configuration must therefore be applied no later than the
// cluster, outside any hook phase, and by one observer at a time.
func TestCephObserverSyncedNoLaterThanCluster(t *testing.T) {
	current, _ := observerConfigs(t)
	docs := observerDocs(t, current)
	wave := func(kind, name string) int {
		t.Helper()
		doc := named(docs, kind, name)
		if doc == nil {
			t.Fatalf("%s %s absent", kind, name)
		}
		if hook := dig(doc, "metadata", "annotations", "argocd.argoproj.io/hook"); hook != nil {
			t.Fatalf("%s %s is a hook (%v)", kind, name, hook)
		}
		raw, ok := dig(doc, "metadata", "annotations", "argocd.argoproj.io/sync-wave").(string)
		if !ok {
			return 0
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			t.Fatalf("%s %s: wave %q", kind, name, raw)
		}
		return n
	}
	config, observer, cluster := wave("ConfigMap", "officina-readiness"), wave("Deployment", "officina-readiness"), wave("CephCluster", "rook-ceph")
	if config > observer || observer > cluster {
		t.Fatalf("waves: configuration %d, observer %d, cluster %d", config, observer, cluster)
	}
	for _, kind := range []string{"ServiceAccount", "Role", "RoleBinding", "CephClient"} {
		if w := wave(kind, "officina-readiness"); w > observer {
			t.Fatalf("%s officina-readiness in wave %d, after the observer (%d)", kind, w, observer)
		}
	}
	if dig(named(docs, "Deployment", "officina-readiness"), "spec", "strategy", "type") != "Recreate" {
		t.Fatal("two observers may run during a replacement")
	}
	// The guard is a hook of the same phase, in a later wave than the cluster.
	guard := named(docs, "Job", "object-store-ceph-guard")
	if dig(guard, "metadata", "annotations", "argocd.argoproj.io/hook") != "Sync" {
		t.Fatal("guard does not run in the phase of the cluster")
	}
	if raw, _ := dig(guard, "metadata", "annotations", "argocd.argoproj.io/sync-wave").(string); raw != strconv.Itoa(cluster+1) {
		t.Fatalf("guard in wave %q, not directly after the cluster (%d)", raw, cluster)
	}
}

// A refused guard must not stay in the way: every guard Job is replaced at the
// next sync attempt, and every Application retries a failed sync.
func TestRefusedGuardIsReplacedAndRetried(t *testing.T) {
	current, _ := observerConfigs(t)
	for _, chart := range []string{"object-store", "identity", "workflows", "audit", "handshake", "conformance", "smoke"} {
		values := map[string]any{"lab": map[string]any{"caCertificate": "test-ca"}, "readiness": map[string]any{"enabled": true, "producerImage": "mirror/handshake@sha256:" + strings.Repeat("b", 64), "config": current}}
		docs := renderChartDocs(t, "charts/platform/"+chart, "trial", "target", values)
		hooks := 0
		for _, doc := range docs {
			if dig(doc, "metadata", "annotations", "argocd.argoproj.io/hook") == nil || !strings.HasPrefix(dig(doc, "metadata", "name").(string), "trial-ceph-guard") {
				continue
			}
			hooks++
			if dig(doc, "metadata", "annotations", "argocd.argoproj.io/hook-delete-policy") != "BeforeHookCreation" {
				t.Errorf("%s: %v %v is not replaced before the next attempt", chart, doc["kind"], dig(doc, "metadata", "name"))
			}
		}
		if hooks != 5 {
			t.Errorf("%s: %d guard hook resources, want 5", chart, hooks)
		}
	}
	apps := 0
	for _, app := range docsOfKind(renderRootDocs(t), "Application") {
		apps++
		name := dig(app, "metadata", "name")
		if limit, ok := dig(app, "spec", "syncPolicy", "retry", "limit").(int); !ok || limit < 1 {
			t.Errorf("Application %v does not retry a failed sync", name)
		}
		if dig(app, "spec", "syncPolicy", "automated", "selfHeal") != true {
			t.Errorf("Application %v does not sync automatically", name)
		}
	}
	if apps == 0 {
		t.Fatal("no Application rendered")
	}
}

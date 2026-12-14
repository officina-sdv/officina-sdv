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

// s3Service is the S3 store's Service inside the cluster.
const s3Service = "rook-ceph-rgw-officina.rook-ceph.svc"

// renderApplications renders the root chart with the lab values of a test
// lab after change, and every Application's chart with the values the root
// chart gives it, as Argo CD does. It returns the objects by Application.
func renderApplications(t *testing.T, change func(vals map[string]any)) map[string][]map[string]any {
	t.Helper()
	data, err := os.ReadFile("../../../../conformance/testdata/charts/lab-values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var vals map[string]any
	if err := yaml.Unmarshal(data, &vals); err != nil {
		t.Fatal(err)
	}
	setValue(vals, true, "conformance", "enabled")
	setValue(vals, testDigest, "handshake", "image", "digest")
	if change != nil {
		change(vals)
	}
	out := map[string][]map[string]any{}
	for _, app := range docsOfKind(renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", vals), "Application") {
		appVals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
		path, _ := dig(app, "spec", "source", "path").(string)
		if appVals == nil || !strings.HasPrefix(path, "charts/platform/") {
			continue // a wave marker
		}
		name, _ := dig(app, "metadata", "name").(string)
		namespace, _ := dig(app, "spec", "destination", "namespace").(string)
		out[name] = renderChartDocs(t, path, name, namespace, appVals)
	}
	return out
}

// stringsIn collects every string a rendered object holds, at any depth.
func stringsIn(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			stringsIn(e, out)
		}
	case []any:
		for _, e := range x {
			stringsIn(e, out)
		}
	case string:
		*out = append(*out, x)
	}
}

// s3Ports returns the port that follows each mention of the S3 store's
// Service in s ("" when none follows).
func s3Ports(s string) []string {
	var out []string
	for {
		i := strings.Index(s, s3Service)
		if i < 0 {
			return out
		}
		s = s[i+len(s3Service):]
		port := ""
		if strings.HasPrefix(s, ":") {
			n := 1
			for n < len(s) && s[n] >= '0' && s[n] <= '9' {
				n++
			}
			port = s[1:n]
		}
		out = append(out, port)
	}
}

// policyPorts returns the ports a NetworkPolicy opens, in both directions.
func policyPorts(policy map[string]any) []string {
	var out []string
	for _, direction := range []string{"ingress", "egress"} {
		for _, rule := range anyList(dig(policy, "spec", direction)) {
			for _, p := range anyList(anyMap(rule)["ports"]) {
				out = append(out, fmt.Sprint(anyMap(p)["port"]))
			}
		}
	}
	return out
}

// The object store declares the port of its S3 Service once, in the root
// chart's values. Every consumer inside the cluster dials that port: the
// object gateway's Service and its route, the handshake jobs, scheduled
// jobs and rotation workflow, the audit collector, the workflow artefact
// store and its token service. A consumer that names the Service without a
// port would dial port 80, which nothing serves; one that repeats the
// number would stay behind when the declared port changes.
//
// A network policy selects pods, not the Service, and the storage operator
// makes the gateway pods listen on a port of its own whatever the Service
// port is. That port is declared once as well, and every S3 policy opens
// it and nothing else; it does not follow the Service port.
func TestEveryS3ConsumerUsesTheDeclaredPort(t *testing.T) {
	cases := map[string]struct {
		change func(vals map[string]any)
		// port is the Service port, podPort the gateway pods' port.
		port, podPort string
	}{
		"declared defaults":    {nil, "8080", "8080"},
		"another Service port": {func(vals map[string]any) { setValue(vals, 18080, "objectStore", "port") }, "18080", "8080"},
		"another pod port":     {func(vals map[string]any) { setValue(vals, 18081, "objectStore", "gatewayPodPort") }, "8080", "18081"},
	}
	// The least number of times each consumer names the Service, so that an
	// empty rendering cannot pass.
	least := map[string]int{"handshake-storage": 1, "handshake": 12, "audit": 1, "argo-workflows": 2}
	// The network policies between the consumers and the object gateway.
	policies := map[string][]string{
		"namespaces":   {"officina-handshake/allow-s3-egress", "officina-workflows/allow-s3-egress"},
		"audit":        {"officina-audit-collector/allow-s3-egress"},
		"conformance":  {"officina-conformance/allow-s3-egress"},
		"object-store": {"rook-ceph/allow-s3-from-platform", "rook-ceph/allow-s3-from-gateway"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			apps := renderApplications(t, c.change)
			for app, docs := range apps {
				mentions := 0
				for _, d := range docs {
					var all []string
					stringsIn(d, &all)
					for _, s := range all {
						for _, port := range s3Ports(s) {
							mentions++
							if port != c.port {
								t.Errorf("Application %s, %v %v: names the S3 Service with port %q, want %s", app, d["kind"], dig(d, "metadata", "name"), port, c.port)
							}
						}
					}
				}
				if mentions < least[app] {
					t.Errorf("Application %s names the S3 Service %d times, want at least %d", app, mentions, least[app])
				}
			}
			for app, names := range policies {
				for _, name := range names {
					namespace, policy, _ := strings.Cut(name, "/")
					var found map[string]any
					for _, d := range docsOfKind(apps[app], "NetworkPolicy") {
						if dig(d, "metadata", "namespace") == namespace && dig(d, "metadata", "name") == policy {
							found = d
						}
					}
					if found == nil {
						t.Errorf("Application %s renders no NetworkPolicy %s", app, name)
						continue
					}
					if got := policyPorts(found); !slices.Equal(got, []string{c.podPort}) {
						t.Errorf("NetworkPolicy %s opens ports %v, want only the gateway pods' port %s", name, got, c.podPort)
					}
				}
			}
			store := named(apps["object-store"], "CephObjectStore", "officina")
			if got := fmt.Sprint(dig(store, "spec", "gateway", "port")); got != c.port {
				t.Errorf("the object gateway listens on %s, want %s", got, c.port)
			}
			route := named(apps["object-store"], "HTTPRoute", "s3")
			var backends []string
			for _, rule := range anyList(dig(route, "spec", "rules")) {
				for _, b := range anyList(anyMap(rule)["backendRefs"]) {
					backends = append(backends, fmt.Sprintf("%v:%v", anyMap(b)["name"], anyMap(b)["port"]))
				}
			}
			if want := []string{"rook-ceph-rgw-officina:" + c.port}; !slices.Equal(backends, want) {
				t.Errorf("the S3 route forwards to %v, want %v", backends, want)
			}
		})
	}
}

// Both ports are declared in the root chart only: no platform chart carries
// a value for either, so a chart rendered without the root application's
// values fails instead of using a port of its own.
func TestPlatformChartsDeclareNoS3Port(t *testing.T) {
	for _, chart := range []string{"namespaces", "object-store", "handshake", "audit", "workflows", "conformance"} {
		data, err := os.ReadFile("../../../../charts/platform/" + chart + "/values.yaml")
		if err != nil {
			t.Fatal(err)
		}
		var vals map[string]any
		if err := yaml.Unmarshal(data, &vals); err != nil {
			t.Fatal(err)
		}
		if ports := dig(vals, "global", "objectStore"); ports != nil {
			t.Errorf("chart %s declares its own S3 ports %v", chart, ports)
		}
		var all []string
		stringsIn(vals, &all)
		for _, s := range all {
			for _, port := range s3Ports(s) {
				if port != "" {
					t.Errorf("chart %s names the S3 Service with the literal port %s in its values", chart, port)
				}
			}
		}
		for _, key := range [][]string{{"ports", "rgw"}, {"objectStore", "port"}} {
			if port := dig(vals, key...); port != nil {
				t.Errorf("chart %s declares its own S3 port %v as %s", chart, port, strings.Join(key, "."))
			}
		}
	}
}

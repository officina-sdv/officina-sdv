// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"maps"
	"slices"
	"testing"
)

// The object gateway's STS fetches the identity provider's discovery
// document and keys from https://keycloak.<zone>, which the cluster resolver
// answers with the shared gateway's address. Cilium sends a pod's packets for
// the gateway to the node's Envoy before any network policy applies; Envoy
// then checks the pod's own egress policy against the backend the route
// selects, a Keycloak pod on Keycloak's HTTP port, and answers 403 "Access
// denied" when it is not allowed. So the gateway pods' egress names the
// Keycloak pods and port, limited to GET on the realm's discovery document
// and keys; an egress rule to the gateway's address grants nothing, and no
// broader rule to Keycloak may exist beside the narrow one.
func TestObjectGatewayReachesTheIdentityProvider(t *testing.T) {
	apps := renderApplications(t, nil)
	var cnp map[string]any
	for _, d := range docsOfKind(apps["object-store"], "CiliumNetworkPolicy") {
		if dig(d, "metadata", "namespace") == "rook-ceph" && dig(d, "metadata", "name") == "allow-identity-provider-egress" {
			cnp = d
		}
	}
	if cnp == nil {
		t.Fatal("Application object-store renders no CiliumNetworkPolicy rook-ceph/allow-identity-provider-egress")
	}
	if got := anyMap(dig(cnp, "spec", "endpointSelector", "matchLabels")); !maps.Equal(got, map[string]any{"app": "rook-ceph-rgw"}) {
		t.Errorf("the policy selects %v, want only the object gateway pods (app=rook-ceph-rgw)", got)
	}
	if ing := dig(cnp, "spec", "ingress"); ing != nil {
		t.Errorf("the policy also has ingress rules %v, want egress only", ing)
	}

	keycloakPort := ""
	for _, d := range docsOfKind(apps["identity"], "Keycloak") {
		keycloakPort = fmt.Sprint(dig(d, "spec", "http", "httpPort"))
	}
	keycloakPods := map[string]any{}
	for _, d := range docsOfKind(apps["databases"], "NetworkPolicy") {
		if dig(d, "metadata", "namespace") == "keycloak" && dig(d, "metadata", "name") == "allow-gateway-to-keycloak" {
			keycloakPods = anyMap(dig(d, "spec", "podSelector", "matchLabels"))
		}
	}
	if keycloakPort == "" || len(keycloakPods) == 0 {
		t.Fatalf("Keycloak's HTTP port %q or pod labels %v not found in the identity and databases Applications", keycloakPort, keycloakPods)
	}
	wantPeer := map[string]any{"k8s:io.kubernetes.pod.namespace": "keycloak"}
	maps.Copy(wantPeer, keycloakPods)

	rules := anyList(dig(cnp, "spec", "egress"))
	if len(rules) != 1 {
		t.Fatalf("egress rules %v, want exactly one", rules)
	}
	rule := anyMap(rules[0])
	for k := range rule {
		if k != "toEndpoints" && k != "toPorts" {
			t.Errorf("egress rule has %s, want only toEndpoints and toPorts", k)
		}
	}
	peers := anyList(rule["toEndpoints"])
	if len(peers) != 1 || !maps.Equal(anyMap(dig(anyMap(peers[0]), "matchLabels")), wantPeer) {
		t.Errorf("egress peers %v, want only the Keycloak pods %v", peers, wantPeer)
	}
	toPorts := anyList(rule["toPorts"])
	if len(toPorts) != 1 {
		t.Fatalf("toPorts %v, want exactly one entry", toPorts)
	}
	var ports []string
	for _, p := range anyList(anyMap(toPorts[0])["ports"]) {
		ports = append(ports, fmt.Sprintf("%v/%v", anyMap(p)["port"], anyMap(p)["protocol"]))
	}
	if !slices.Equal(ports, []string{keycloakPort + "/TCP"}) {
		t.Errorf("egress ports %v, want only Keycloak's HTTP port %s/TCP", ports, keycloakPort)
	}
	var requests []string
	for _, h := range anyList(dig(anyMap(toPorts[0]), "rules", "http")) {
		hm := anyMap(h)
		if len(hm) != 2 {
			t.Errorf("HTTP rule %v, want only a method and a path", hm)
		}
		requests = append(requests, fmt.Sprintf("%v %v", hm["method"], hm["path"]))
	}
	want := []string{
		`GET /realms/officina/\.well-known/openid-configuration`,
		`GET /realms/officina/protocol/openid-connect/certs`,
	}
	if !slices.Equal(requests, want) {
		t.Errorf("HTTP rules %q, want exactly %q", requests, want)
	}

	// No other policy of rook-ceph opens a wider path: no address rule, and
	// no rule to Keycloak's namespace without the HTTP limit.
	for _, d := range docsOfKind(apps["object-store"], "NetworkPolicy") {
		if dig(d, "metadata", "namespace") != "rook-ceph" {
			continue
		}
		for _, r := range anyList(dig(d, "spec", "egress")) {
			for _, to := range anyList(anyMap(r)["to"]) {
				tm := anyMap(to)
				if tm["ipBlock"] != nil || dig(tm, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") == "keycloak" {
					t.Errorf("NetworkPolicy rook-ceph/%v allows egress to %v", dig(d, "metadata", "name"), tm)
				}
			}
		}
	}
}

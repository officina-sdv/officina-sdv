// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// apiserverNamespaces are the namespaces of the GitOps charts whose pods call
// the Kubernetes API, with the Application that renders each.
var apiserverNamespaces = map[string][]string{
	"namespaces":     {"kyverno", "officina-handshake", "officina-workflows", "officina-smoke"},
	"databases":      {"cnpg-system", "keycloak"},
	"object-store":   {"rook-ceph-operator", "rook-ceph"},
	"audit":          {"officina-audit-collector"},
	"kueue":          {"kueue-system"},
	"argo-events":    {"argo-events"},
	"argo-workflows": {"argo-workflows"},
}

// requireAPIServerEntityPolicy checks one rendered API-server egress policy:
// a Cilium policy for every pod of its namespace whose only destination is
// the kube-apiserver entity on the API server's port, with no address.
func requireAPIServerEntityPolicy(t *testing.T, where string, d map[string]any) {
	t.Helper()
	if d["apiVersion"] != "cilium.io/v2" {
		t.Errorf("%s: apiVersion %v, want cilium.io/v2", where, d["apiVersion"])
	}
	if sel, ok := dig(d, "spec", "endpointSelector").(map[string]any); !ok || len(sel) != 0 {
		t.Errorf("%s: endpointSelector %v, want every pod ({})", where, dig(d, "spec", "endpointSelector"))
	}
	egress := anyList(dig(d, "spec", "egress"))
	if len(egress) != 1 {
		t.Fatalf("%s: %d egress rules, want 1", where, len(egress))
	}
	rule, _ := egress[0].(map[string]any)
	if got := strs(rule["toEntities"]); !slices.Equal(got, []string{"kube-apiserver"}) {
		t.Errorf("%s: toEntities %v, want [kube-apiserver]", where, got)
	}
	for _, k := range []string{"toCIDR", "toCIDRSet", "toEndpoints", "toServices", "toFQDNs", "toNodes"} {
		if _, ok := rule[k]; ok {
			t.Errorf("%s: egress names %s besides the entity", where, k)
		}
	}
	if got := fmt.Sprint(rule["toPorts"]); got != "[map[ports:[map[port:6443 protocol:TCP]]]]" {
		t.Errorf("%s: toPorts %s, want 6443/TCP only", where, got)
	}
	if ing := dig(d, "spec", "ingress"); ing != nil {
		t.Errorf("%s: the egress policy also allows ingress %v", where, ing)
	}
}

// The GitOps charts allow API-server egress with a Cilium policy that names
// the kube-apiserver entity, never with a NetworkPolicy of addresses: with
// Cilium's kube-proxy replacement the Service address is translated before
// policy, and address rules do not select node addresses.
func TestGitOpsAPIServerEgressNamesTheEntity(t *testing.T) {
	root := renderRootDocs(t)
	apps := make([]string, 0, len(apiserverNamespaces))
	for a := range apiserverNamespaces {
		apps = append(apps, a)
	}
	sort.Strings(apps)
	for _, appName := range apps {
		app, vals := handshakeApp(t, root, appName)
		chart, _ := dig(app, "spec", "source", "path").(string)
		ns, _ := dig(app, "spec", "destination", "namespace").(string)
		docs := renderChartDocs(t, chart, appName, ns, vals)
		for _, np := range docsOfKind(docs, "NetworkPolicy") {
			md, _ := np["metadata"].(map[string]any)
			if md["name"] == "allow-apiserver-egress" {
				t.Errorf("%s: NetworkPolicy %s/allow-apiserver-egress still allows the API server by address", appName, md["namespace"])
			}
			for _, e := range anyList(dig(np, "spec", "egress")) {
				for _, to := range anyList(e.(map[string]any)["to"]) {
					cidr := fmt.Sprint(dig(to.(map[string]any), "ipBlock", "cidr"))
					if cidr == "10.43.0.1/32" || strings.HasPrefix(cidr, "192.0.2.1") && strings.HasSuffix(cidr, "/32") && cidr != "192.0.2.10/32" {
						t.Errorf("%s: NetworkPolicy %s/%s allows egress to the API server address %s", appName, md["namespace"], md["name"], cidr)
					}
				}
			}
		}
		var got []string
		for _, d := range docsOfKind(docs, "CiliumNetworkPolicy") {
			md, _ := d["metadata"].(map[string]any)
			if md["name"] != "allow-apiserver-egress" {
				continue
			}
			nsName, _ := md["namespace"].(string)
			got = append(got, nsName)
			requireAPIServerEntityPolicy(t, appName+" "+nsName, d)
			// The policy syncs with its namespace, before the workloads.
			wave := dig(d, "metadata", "annotations", "argocd.argoproj.io/sync-wave")
			nsDoc := named(docs, "Namespace", nsName)
			if nsDoc != nil && wave != dig(nsDoc, "metadata", "annotations", "argocd.argoproj.io/sync-wave") {
				t.Errorf("%s: policy wave %v differs from namespace %s", appName, wave, nsName)
			}
		}
		sort.Strings(got)
		want := slices.Clone(apiserverNamespaces[appName])
		sort.Strings(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: API-server egress policies in %v, want %v", appName, got, want)
		}
	}
}

// Argo CD may manage the Cilium policies the GitOps charts render.
func TestArgoCDManagesCiliumPolicies(t *testing.T) {
	data, err := os.ReadFile("../../../../bootloader/tofu/stage3-foundation/values/argocd-clusterrole.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`apiGroups: \[cilium\.io\]\s+resources: \[ciliumnetworkpolicies\]`).Match(data) {
		t.Error("Argo CD's ClusterRole does not allow cilium.io ciliumnetworkpolicies")
	}
}

// The deployer's namespace module allows API-server egress the same way:
// its local chart renders the Cilium entity policy, and the module has no
// NetworkPolicy of API-server addresses.
func TestDeployerNamespaceModuleAPIServerEgressNamesTheEntity(t *testing.T) {
	tf, err := os.ReadFile("../../../../bootloader/tofu/modules/namespace/main.tf")
	if err != nil {
		t.Fatal(err)
	}
	s := string(tf)
	if strings.Contains(s, `resource "kubernetes_network_policy_v1" "apiserver"`) || strings.Contains(s, "10.43.0.1") {
		t.Error("the namespace module still allows the API server by address")
	}
	res := regexp.MustCompile(`(?s)resource "helm_release" "apiserver_egress" \{(.*?)\n\}`).FindStringSubmatch(s)
	if res == nil {
		t.Fatal("the namespace module has no helm_release apiserver_egress")
	}
	for _, want := range []string{
		"count     = var.allow_apiserver ? 1 : 0",
		`chart     = "${path.module}/charts/apiserver-egress"`,
		"namespace = local.namespace",
	} {
		if !strings.Contains(res[1], want) {
			t.Errorf("helm_release apiserver_egress lacks %s", want)
		}
	}
	docs := renderChartDocs(t, "bootloader/tofu/modules/namespace/charts/apiserver-egress", "allow-apiserver-egress", "openbao", nil)
	cnp := named(docs, "CiliumNetworkPolicy", "allow-apiserver-egress")
	if len(docs) != 1 || cnp == nil {
		t.Fatalf("the module chart renders %d objects, want the one Cilium policy", len(docs))
	}
	if ns := dig(cnp, "metadata", "namespace"); ns != "openbao" {
		t.Errorf("policy namespace %v, want the release namespace", ns)
	}
	requireAPIServerEntityPolicy(t, "module chart", cnp)
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"slices"
	"sort"
	"strings"
	"testing"
)

// eventsNamespace is the namespace of the argo-events Application; an
// object rendered without a namespace lands there.
const eventsNamespace = "argo-events"

func docNamespace(d map[string]any) string {
	if ns, _ := dig(d, "metadata", "namespace").(string); ns != "" {
		return ns
	}
	return eventsNamespace
}

// bindsAccount reports whether a binding names the service account.
func bindsAccount(binding map[string]any, namespace, name string) bool {
	subjects, _ := binding["subjects"].([]any)
	for _, s := range subjects {
		sm, _ := s.(map[string]any)
		ns, _ := sm["namespace"].(string)
		if ns == "" {
			ns = docNamespace(binding)
		}
		if sm["kind"] == "ServiceAccount" && sm["name"] == name && ns == namespace {
			return true
		}
	}
	return false
}

// accountGrants returns what the Roles bound to the service account in one
// namespace allow, as "group/resource verb" (the core group is empty).
func accountGrants(t *testing.T, docs []map[string]any, namespace, saNamespace, sa string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, rb := range docsOfKind(docs, "RoleBinding") {
		if docNamespace(rb) != namespace || !bindsAccount(rb, saNamespace, sa) {
			continue
		}
		if kind := dig(rb, "roleRef", "kind"); kind != "Role" {
			t.Errorf("RoleBinding %s/%s refers to a %v, want a Role of its namespace", namespace, dig(rb, "metadata", "name"), kind)
			continue
		}
		var role map[string]any
		for _, r := range docsOfKind(docs, "Role") {
			if docNamespace(r) == namespace && dig(r, "metadata", "name") == dig(rb, "roleRef", "name") {
				role = r
			}
		}
		if role == nil {
			t.Errorf("RoleBinding %s/%s refers to Role %v, which is not rendered there", namespace, dig(rb, "metadata", "name"), dig(rb, "roleRef", "name"))
			continue
		}
		rules, _ := role["rules"].([]any)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			for _, g := range strs(rm["apiGroups"]) {
				for _, res := range strs(rm["resources"]) {
					for _, v := range strs(rm["verbs"]) {
						out[g+"/"+res+" "+v] = true
					}
				}
			}
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The Argo Events controller reconciles one namespace, the one named by
// --managed-namespace, which is not its own: the break-glass event path
// lives in officina-system. The locked chart renders the controller's Role
// and RoleBinding only in the controller's own namespace, so the platform
// renders them in the managed namespace too. Without them the controller
// cannot list what it watches there and exits when its caches do not sync.
//
// The rights in the managed namespace are exactly those the locked chart
// gives its controller: nothing is missing and nothing is added, and none
// of it is cluster-wide.
func TestEventsControllerHasItsRightsInTheManagedNamespace(t *testing.T) {
	_, vals := handshakeApp(t, renderRootDocs(t), "argo-events")
	docs := renderChartDocs(t, "charts/platform/workflows", "argo-events", eventsNamespace, vals)

	controller := named(docs, "Deployment", "argo-events-controller-manager")
	if controller == nil {
		t.Fatal("no Argo Events controller Deployment")
	}
	spec, _ := dig(controller, "spec", "template", "spec").(map[string]any)
	sa, _ := spec["serviceAccountName"].(string)
	if sa == "" {
		t.Fatal("the controller names no service account")
	}
	cs, _ := spec["containers"].([]any)
	if len(cs) != 1 {
		t.Fatalf("the controller has %d containers, want one", len(cs))
	}
	args := strs(cs[0].(map[string]any)["args"])
	if !slices.Contains(args, "--namespaced") {
		t.Errorf("controller arguments %v: the controller is not namespaced", args)
	}
	managed := ""
	if i := slices.Index(args, "--managed-namespace"); i >= 0 && i+1 < len(args) {
		managed = args[i+1]
	}
	if managed != "officina-system" {
		t.Fatalf("controller arguments %v: managed namespace %q, want officina-system, where the break-glass event path lives", args, managed)
	}

	got := accountGrants(t, docs, managed, eventsNamespace, sa)
	if len(got) == 0 {
		t.Fatalf("service account %s/%s has no Role and RoleBinding in its managed namespace %s", eventsNamespace, sa, managed)
	}

	// What the controller lists and watches when it starts.
	for _, res := range []string{
		"argoproj.io/eventbus", "argoproj.io/eventsources", "argoproj.io/sensors",
		"apps/statefulsets", "apps/deployments", "/services", "/configmaps",
	} {
		for _, verb := range []string{"list", "watch"} {
			if !got[res+" "+verb] {
				t.Errorf("the controller may not %s %s in %s", verb, res, managed)
			}
		}
	}

	// What the locked chart gives its controller, in the only namespace it
	// renders the rights in.
	chart := accountGrants(t, docs, eventsNamespace, eventsNamespace, sa)
	if len(chart) == 0 {
		t.Fatal("the locked chart renders no Role and RoleBinding for its controller")
	}
	if g, c := sortedKeys(got), sortedKeys(chart); !slices.Equal(g, c) {
		var missing, extra []string
		for _, k := range c {
			if !got[k] {
				missing = append(missing, k)
			}
		}
		for _, k := range g {
			if !chart[k] {
				extra = append(extra, k)
			}
		}
		t.Errorf("rights in %s differ from the locked chart's controller role:\n missing %v\n added   %v", managed, missing, extra)
	}
	for _, k := range sortedKeys(got) {
		if strings.Contains(k, "*") {
			t.Errorf("wildcard right %q in %s", k, managed)
		}
	}
}

// The controller's rights stay inside its own and its managed namespace:
// no ClusterRoleBinding names its service account, no ClusterRole is
// rendered for it, and no RoleBinding gives it rights anywhere else.
func TestEventsControllerHasNoClusterWideRights(t *testing.T) {
	_, vals := handshakeApp(t, renderRootDocs(t), "argo-events")
	docs := renderChartDocs(t, "charts/platform/workflows", "argo-events", eventsNamespace, vals)
	const sa = "argo-events-controller-manager"
	if named(docs, "ServiceAccount", sa) == nil {
		t.Fatalf("no ServiceAccount %s", sa)
	}

	for _, crb := range docsOfKind(docs, "ClusterRoleBinding") {
		if bindsAccount(crb, eventsNamespace, sa) {
			t.Errorf("ClusterRoleBinding %v gives the controller cluster-wide rights", dig(crb, "metadata", "name"))
		}
	}
	// The locked chart names the controller's role, namespaced or not, as
	// it names the controller.
	if named(docs, "ClusterRole", sa) != nil {
		t.Errorf("ClusterRole %s is rendered for the controller", sa)
	}
	if named(docs, "ClusterRoleBinding", sa) != nil {
		t.Errorf("ClusterRoleBinding %s is rendered for the controller", sa)
	}
	var namespaces []string
	for _, rb := range docsOfKind(docs, "RoleBinding") {
		if !bindsAccount(rb, eventsNamespace, sa) {
			continue
		}
		namespaces = append(namespaces, docNamespace(rb))
		if kind := dig(rb, "roleRef", "kind"); kind != "Role" {
			t.Errorf("RoleBinding %s/%v binds the controller to a %v", docNamespace(rb), dig(rb, "metadata", "name"), kind)
		}
	}
	sort.Strings(namespaces)
	if want := []string{eventsNamespace, "officina-system"}; !slices.Equal(namespaces, want) {
		t.Errorf("the controller has rights in %v, want exactly %v", namespaces, want)
	}
}

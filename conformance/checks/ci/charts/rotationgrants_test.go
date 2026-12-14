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

// apiCall is one Kubernetes API request of the secret rotation. An empty
// namespace is a cluster-wide request, an empty name a collection.
type apiCall struct {
	verb, group, resource, namespace, name string
	why                                    string
}

func (c apiCall) String() string {
	res := c.resource
	if c.group != "" {
		res += "." + c.group
	}
	where := "cluster-wide"
	if c.namespace != "" {
		where = c.namespace + "/" + c.name
		if c.name == "" {
			where = "in " + c.namespace
		}
	} else if c.name != "" {
		where = c.name
	}
	return fmt.Sprintf("%s %s %s", c.verb, res, where)
}

// platformDocs renders every Application of the test lab, as
// renderApplications does, and sets the Application's destination namespace
// on each object rendered without one.
func platformDocs(t *testing.T) []map[string]any {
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
	var out []map[string]any
	for _, app := range docsOfKind(renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", vals), "Application") {
		appVals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
		path, _ := dig(app, "spec", "source", "path").(string)
		if appVals == nil || !strings.HasPrefix(path, "charts/platform/") {
			continue
		}
		name, _ := dig(app, "metadata", "name").(string)
		namespace, _ := dig(app, "spec", "destination", "namespace").(string)
		for _, d := range renderChartDocs(t, path, name, namespace, appVals) {
			if md, _ := d["metadata"].(map[string]any); md != nil && md["namespace"] == nil {
				md["namespace"] = namespace
			}
			out = append(out, d)
		}
	}
	return out
}

// ruleAllows reports whether one RBAC rule allows the call.
func ruleAllows(rule map[string]any, c apiCall) bool {
	match := func(list []string, v string) bool { return slices.Contains(list, v) || slices.Contains(list, "*") }
	if !match(strs(rule["apiGroups"]), c.group) || !match(strs(rule["resources"]), c.resource) || !match(strs(rule["verbs"]), c.verb) {
		return false
	}
	names := strs(rule["resourceNames"])
	return len(names) == 0 || c.name != "" && slices.Contains(names, c.name)
}

// accountAllowed reports whether the Roles and ClusterRoles bound to the
// service account allow the call, and names the granting binding.
func accountAllowed(docs []map[string]any, saNamespace, sa string, c apiCall) (bool, string) {
	roleRules := func(kind, namespace, name string) []any {
		for _, r := range docsOfKind(docs, kind) {
			if dig(r, "metadata", "name") == name && (kind == "ClusterRole" || dig(r, "metadata", "namespace") == namespace) {
				rules, _ := r["rules"].([]any)
				return rules
			}
		}
		return nil
	}
	check := func(binding map[string]any, kind string) (bool, string) {
		if !bindsAccount(binding, saNamespace, sa) {
			return false, ""
		}
		ns, _ := dig(binding, "metadata", "namespace").(string)
		refKind, _ := dig(binding, "roleRef", "kind").(string)
		refName, _ := dig(binding, "roleRef", "name").(string)
		for _, r := range roleRules(refKind, ns, refName) {
			if ruleAllows(anyMap(r), c) {
				return true, fmt.Sprintf("%s %s/%v → %s %s", kind, ns, dig(binding, "metadata", "name"), refKind, refName)
			}
		}
		return false, ""
	}
	for _, crb := range docsOfKind(docs, "ClusterRoleBinding") {
		if ok, by := check(crb, "ClusterRoleBinding"); ok {
			return true, by
		}
	}
	if c.namespace == "" {
		return false, ""
	}
	for _, rb := range docsOfKind(docs, "RoleBinding") {
		if dig(rb, "metadata", "namespace") != c.namespace {
			continue
		}
		if ok, by := check(rb, "RoleBinding"); ok {
			return true, by
		}
	}
	return false, ""
}

// rotationEntry is the part of an inventory entry the rotation reads.
type rotationEntry struct {
	Name      string `yaml:"name"`
	Path      string `yaml:"path"`
	Rotation  string `yaml:"rotation"`
	Consumers []struct {
		Namespace string `yaml:"namespace"`
		Kind      string `yaml:"kind"`
		Name      string `yaml:"name"`
	} `yaml:"consumers"`
}

// workloadResource is the workload the rotation restarts for a consumer kind
// (the identity provider runs in the StatefulSet named after its Keycloak
// resource); other kinds are not restarted.
var workloadResource = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "Keycloak": "statefulsets"}

// rotationCalls lists every Kubernetes API request officina-handshake
// rotate-secrets makes, as the handshake's code does: the S3 store's
// administration key from --rgw-credentials before any entry, and per
// rotatable entry the External Secrets delivery wait (list every
// ExternalSecret, force and read each that reads the entry, and read its
// Secret where a key may hold the compared property), the rolling restart of each
// restartable consumer, and for the identity provider's database its two
// login roles' Secrets and the database Cluster. Entries no ExternalSecret
// reads are returned apart: their rotation stops at the delivery wait.
func rotationCalls(t *testing.T, docs []map[string]any, args []string) (calls []apiCall, undelivered []string) {
	t.Helper()
	ref := ""
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--rgw-credentials=secret:"); ok {
			ref = v
		}
	}
	ns, name, ok := strings.Cut(ref, "/")
	if !ok || ns == "" || name == "" {
		t.Fatalf("the rotation's arguments %v name no --rgw-credentials=secret:<namespace>/<name>", args)
	}
	calls = append(calls, apiCall{"get", "", "secrets", ns, name, "the S3 store's administration key (--rgw-credentials)"})

	data, err := os.ReadFile("../../../../charts/platform/handshake/managed-secrets.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var inv struct {
		Secrets []rotationEntry `yaml:"secrets"`
	}
	if err := yaml.Unmarshal(data, &inv); err != nil {
		t.Fatal(err)
	}
	ess := docsOfKind(docs, "ExternalSecret")
	for _, e := range inv.Secrets {
		if e.Path == "" || !slices.Contains([]string{"keycloak-grace", "dual-key", "regenerate-and-roll"}, e.Rotation) {
			continue
		}
		var restart []apiCall
		for _, c := range e.Consumers {
			if res, ok := workloadResource[c.Kind]; ok {
				why := e.Name + ": rolling restart of " + c.Kind + " " + c.Namespace + "/" + c.Name
				restart = append(restart, apiCall{"patch", "apps", res, c.Namespace, c.Name, why}, apiCall{"get", "apps", res, c.Namespace, c.Name, why})
			}
		}
		// A client secret the registry takes through its API, or one no
		// workload restarts for, needs no delivery.
		delivered := e.Rotation != "keycloak-grace" || e.Name != "sso-harbor" && len(restart) > 0
		if delivered {
			why := e.Name + ": External Secrets delivery"
			calls = append(calls, apiCall{"list", "external-secrets.io", "externalsecrets", "", "", why})
			readers := 0
			for _, es := range ess {
				if !slices.Contains(remoteKeys(es), strings.TrimPrefix(e.Path, "kv/")) {
					continue
				}
				readers++
				esNS, _ := dig(es, "metadata", "namespace").(string)
				esName, _ := dig(es, "metadata", "name").(string)
				calls = append(calls,
					apiCall{"patch", "external-secrets.io", "externalsecrets", esNS, esName, why},
					apiCall{"get", "external-secrets.io", "externalsecrets", esNS, esName, why})
				direct := false
				for _, d := range anyList(dig(es, "spec", "data")) {
					if p, _ := dig(anyMap(d), "remoteRef", "property").(string); p != "" {
						direct = true
					}
				}
				// The key the rotation compares (for a regenerated entry the
				// first of its keys) is known only on the lab: any property
				// read may be it.
				if direct {
					target, _ := dig(es, "spec", "target", "name").(string)
					if target == "" {
						target = esName
					}
					calls = append(calls, apiCall{"get", "", "secrets", esNS, target, why + " into Secret " + target})
				}
			}
			if readers == 0 {
				undelivered = append(undelivered, e.Name)
			}
		}
		calls = append(calls, restart...)
		// A client secret a consumer reads from its own Secret (no
		// ExternalSecret) is written there: read, then updated. The Secret
		// is created only when it is missing.
		for _, c := range e.Consumers {
			if e.Rotation == "keycloak-grace" && c.Kind == "Secret" {
				why := e.Name + ": the consumer's Secret " + c.Namespace + "/" + c.Name
				calls = append(calls, apiCall{"get", "", "secrets", c.Namespace, c.Name, why}, apiCall{"update", "", "secrets", c.Namespace, c.Name, why})
			}
		}
		if e.Name == "keycloak-db" {
			why := e.Name + ": login roles"
			for _, s := range []string{"keycloak-db-keycloak-a", "keycloak-db-keycloak-b"} {
				calls = append(calls, apiCall{"get", "", "secrets", "keycloak", s, why}, apiCall{"update", "", "secrets", "keycloak", s, why})
			}
			calls = append(calls,
				apiCall{"get", "postgresql.cnpg.io", "clusters", "keycloak", "keycloak-db", why},
				apiCall{"patch", "postgresql.cnpg.io", "clusters", "keycloak", "keycloak-db", why})
		}
	}
	return calls, undelivered
}

// The secret rotation runs as its own service account, and every request it
// makes to the Kubernetes API is granted to that account by the rendered
// charts: a request the account may not make ends the rotation with 403
// Forbidden on the lab, after the secrets before it were already renewed.
func TestSecretRotationMayMakeEveryRequestItMakes(t *testing.T) {
	docs := platformDocs(t)
	wt := named(docs, "WorkflowTemplate", "officina-secret-rotation")
	if wt == nil {
		t.Fatal("no WorkflowTemplate officina-secret-rotation")
	}
	saNamespace, _ := dig(wt, "metadata", "namespace").(string)
	sa, _ := dig(wt, "spec", "serviceAccountName").(string)
	if sa == "" {
		t.Fatal("the rotation names no service account")
	}
	var args []string
	for _, tpl := range anyList(dig(wt, "spec", "templates")) {
		if c := anyMap(anyMap(tpl)["container"]); c != nil {
			args = strs(c["args"])
		}
	}
	if len(args) == 0 || args[0] != "rotate-secrets" {
		t.Fatalf("the rotation's step runs %v, want rotate-secrets", args)
	}

	calls, undelivered := rotationCalls(t, docs, args)
	if len(calls) < 20 {
		t.Fatalf("only %d requests found; the inventory or the rendering is incomplete", len(calls))
	}
	for _, name := range undelivered {
		t.Logf("%s: no ExternalSecret reads its entry; its rotation stops at the delivery wait", name)
	}
	seen := map[string]bool{}
	for _, c := range calls {
		if seen[c.String()] {
			continue
		}
		seen[c.String()] = true
		ok, by := accountAllowed(docs, saNamespace, sa, c)
		if !ok {
			t.Errorf("%s/%s may not %s (%s)", saNamespace, sa, c, c.why)
			continue
		}
		t.Logf("%s | %s | %s", c, c.why, by)
	}
}

// The evaluation itself: a rule with resource names grants only those
// names and no collection request, a binding in another namespace grants
// nothing, and a ClusterRoleBinding grants everywhere.
func TestRotationGrantEvaluator(t *testing.T) {
	role := func(ns, name string, rule map[string]any) map[string]any {
		return map[string]any{"kind": "Role", "metadata": map[string]any{"namespace": ns, "name": name}, "rules": []any{rule}}
	}
	binding := func(kind, ns, name, refKind string) map[string]any {
		return map[string]any{"kind": kind, "metadata": map[string]any{"namespace": ns, "name": name},
			"roleRef":  map[string]any{"kind": refKind, "name": name},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "sa", "namespace": "home"}}}
	}
	docs := []map[string]any{
		role("a", "one", map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "resourceNames": []any{"s"}, "verbs": []any{"get"}}),
		binding("RoleBinding", "a", "one", "Role"),
		{"kind": "ClusterRole", "metadata": map[string]any{"name": "es"}, "rules": []any{
			map[string]any{"apiGroups": []any{"external-secrets.io"}, "resources": []any{"externalsecrets"}, "verbs": []any{"list"}}}},
		binding("ClusterRoleBinding", "", "es", "ClusterRole"),
	}
	cases := []struct {
		c    apiCall
		want bool
	}{
		{apiCall{verb: "get", resource: "secrets", namespace: "a", name: "s"}, true},
		{apiCall{verb: "get", resource: "secrets", namespace: "a", name: "other"}, false},
		{apiCall{verb: "list", resource: "secrets", namespace: "a"}, false},
		{apiCall{verb: "update", resource: "secrets", namespace: "a", name: "s"}, false},
		{apiCall{verb: "get", resource: "secrets", namespace: "b", name: "s"}, false},
		{apiCall{verb: "list", group: "external-secrets.io", resource: "externalsecrets"}, true},
		{apiCall{verb: "list", group: "external-secrets.io", resource: "externalsecrets", namespace: "b"}, true},
		{apiCall{verb: "patch", group: "external-secrets.io", resource: "externalsecrets"}, false},
	}
	for _, c := range cases {
		if got, _ := accountAllowed(docs, "home", "sa", c.c); got != c.want {
			t.Errorf("%s: allowed %v, want %v", c.c, got, c.want)
		}
	}
	if got, _ := accountAllowed(docs, "elsewhere", "sa", cases[0].c); got {
		t.Error("an account of another namespace is granted")
	}
}

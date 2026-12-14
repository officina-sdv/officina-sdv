// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
)

// shippedObject returns the shipped object of a kind by namespace and name.
func shippedObject(docs []map[string]any, kind, ns, name string) map[string]any {
	for _, d := range docs {
		if d["kind"] == kind && dig(d, "metadata", "namespace") == ns && dig(d, "metadata", "name") == name {
			return d
		}
	}
	return nil
}

// executorTokenName is the Secret the locked workflow controller mounts as
// the executor's API token (volume exec-sa-token) for a service account: the
// first Secret the account lists, else the one its annotation
// workflows.argoproj.io/service-account-token.name names, else
// <account>.service-account-token.
func executorTokenName(account map[string]any) string {
	if s := anyList(account["secrets"]); len(s) > 0 {
		return fmt.Sprint(anyMap(s[0])["name"])
	}
	if n, ok := dig(account, "metadata", "annotations", "workflows.argoproj.io/service-account-token.name").(string); ok {
		return n
	}
	return fmt.Sprint(dig(account, "metadata", "name")) + ".service-account-token"
}

// executorAccounts returns the executor service accounts each shipped
// workflow names, by "<namespace>/<account>" with the workflows naming it.
// A CronWorkflow or Workflow that runs a WorkflowTemplate without an executor
// of its own takes the template's.
func executorAccounts(t *testing.T, docs []map[string]any) map[string][]string {
	t.Helper()
	named := func(spec map[string]any) []string {
		var out []string
		if a, _ := dig(spec, "executor", "serviceAccountName").(string); a != "" {
			out = append(out, a)
		}
		for _, tp := range anyList(spec["templates"]) {
			if a, _ := dig(anyMap(tp), "executor", "serviceAccountName").(string); a != "" {
				out = append(out, a)
			}
		}
		return out
	}
	out := map[string][]string{}
	for _, d := range docs {
		spec := workflowSpec(d)
		if spec == nil {
			continue
		}
		ns := fmt.Sprint(dig(d, "metadata", "namespace"))
		where := fmt.Sprintf("%v/%v", d["kind"], dig(d, "metadata", "name"))
		accounts := named(spec)
		if ref, _ := dig(spec, "workflowTemplateRef", "name").(string); ref != "" && dig(spec, "executor", "serviceAccountName") == nil {
			tmpl := shippedObject(docs, "WorkflowTemplate", ns, ref)
			if tmpl == nil {
				t.Errorf("%s runs the WorkflowTemplate %s/%s, which no platform chart renders", where, ns, ref)
				continue
			}
			accounts = append(accounts, named(workflowSpec(tmpl))...)
		}
		for _, a := range accounts {
			out[ns+"/"+a] = append(out[ns+"/"+a], where)
		}
	}
	return out
}

// The workflow controller mounts the executor's API token from a
// service-account-token Secret into every pod of a workflow that names an
// executor service account (the secret rotation, which also disables the
// token automount). Without that Secret the pod never starts and the
// workflow runs into its deadline. Argo CD manages no Secrets, so a chart
// cannot ship one: the handshake's sso job (a PostSync hook of the
// Application handshake) creates them in officina-handshake, and reads
// exactly the names it creates first. Each executor account is a shipped
// service account whose token Secret is either shipped with the right type
// and account, or one the sso job may read in that namespace.
func TestEveryWorkflowExecutorAccountHasItsTokenSecret(t *testing.T) {
	docs := shippedDocs(t)
	accounts := executorAccounts(t, docs)
	if _, ok := accounts["officina-handshake/officina-secret-rotation"]; !ok {
		t.Fatalf("no shipped workflow names the executor officina-handshake/officina-secret-rotation; found %v", accounts)
	}
	var ssoJobs []string
	for _, j := range docsOfKind(docs, "Job") {
		for _, c := range anyList(dig(j, "spec", "template", "spec", "containers")) {
			if args := strs(anyMap(c)["args"]); len(args) > 0 && args[0] == "sso" {
				ssoJobs = append(ssoJobs, fmt.Sprintf("%v/%v", dig(j, "metadata", "namespace"), dig(j, "metadata", "name")))
			}
		}
	}
	keys := make([]string, 0, len(accounts))
	for k := range accounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		ns, name, _ := strings.Cut(key, "/")
		account := shippedObject(docs, "ServiceAccount", ns, name)
		if account == nil {
			t.Errorf("%v name the executor %s, which no platform chart ships", accounts[key], key)
			continue
		}
		token := executorTokenName(account)
		if s := shippedObject(docs, "Secret", ns, token); s != nil {
			if s["type"] != "kubernetes.io/service-account-token" || dig(s, "metadata", "annotations", "kubernetes.io/service-account.name") != name {
				t.Errorf("executor %s: the shipped Secret %s is not its service-account-token Secret: %v", key, token, s)
			}
			continue
		}
		created := false
		if ns == "officina-handshake" && slices.Contains(ssoJobs, "officina-handshake/officina-handshake-sso") {
			role := shippedObject(docs, "Role", ns, "officina-handshake-secrets")
			for _, r := range anyList(role["rules"]) {
				m := anyMap(r)
				if slices.Contains(strs(m["resources"]), "secrets") && slices.Contains(strs(m["verbs"]), "get") && slices.Contains(strs(m["resourceNames"]), token) {
					created = true
				}
			}
		}
		if !created {
			t.Errorf("%v name the executor %s, whose token Secret %s/%s is neither shipped nor created by the handshake's sso job (sso jobs %v)", accounts[key], key, ns, token, ssoJobs)
		}
	}
}

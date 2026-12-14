// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The CI robot pull Secrets come through their own ClusterSecretStore,
// whose secret store role reads only the robot paths.
func TestRobotPullSecretsUseTheirOwnStore(t *testing.T) {
	root := renderRootDocs(t)
	_, vals := handshakeApp(t, root, "secret-stores")
	stores := renderChartDocs(t, "charts/platform/secret-stores", "secret-stores", "argocd", vals)
	s := named(stores, "ClusterSecretStore", "openbao-robots")
	if s == nil {
		t.Fatal("no ClusterSecretStore openbao-robots")
	}
	if dig(s, "spec", "provider", "vault", "auth", "kubernetes", "role") != "external-secrets-robots" ||
		dig(s, "spec", "provider", "vault", "path") != "kv" {
		t.Errorf("store openbao-robots provider %v", dig(s, "spec", "provider", "vault"))
	}
	if g := named(stores, "ClusterSecretStore", "openbao"); g == nil || dig(g, "spec", "provider", "vault", "auth", "kubernetes", "role") != "external-secrets" {
		t.Error("the general store openbao changed")
	}

	docs, _ := renderClients(t)
	for _, es := range docsOfKind(docs, "ExternalSecret") {
		name, _ := dig(es, "metadata", "name").(string)
		if strings.HasPrefix(name, "harbor-robot-") && dig(es, "spec", "secretStoreRef", "name") != "openbao-robots" {
			t.Errorf("ExternalSecret %s uses store %v, want openbao-robots", name, dig(es, "spec", "secretStoreRef", "name"))
		}
	}
}

// ci.charts renders the handshake chart as released: the test lab values
// carry a placeholder pinned digest that both handshake Applications pass
// on, so the controller's ClusterRole is checked against the jobs, the
// CronJob and the workflow objects.
func TestHandshakeIsRenderedReleased(t *testing.T) {
	digest := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	root := renderRootDocs(t)
	for _, app := range []string{"handshake", "handshake-storage"} {
		_, vals := handshakeApp(t, root, app)
		if d, _ := dig(vals, "image", "digest").(string); !digest.MatchString(d) {
			t.Errorf("Application %s image digest %q, want a pinned digest", app, d)
		}
	}
	data, err := os.ReadFile("../../../../bootloader/tofu/stage3-foundation/values/argocd-clusterrole.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cr struct {
		Rules []struct {
			APIGroups []string `yaml:"apiGroups"`
			Resources []string `yaml:"resources"`
		} `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &cr); err != nil {
		t.Fatal(err)
	}
	grants := func(group, res string) bool {
		for _, r := range cr.Rules {
			if slices.Contains(r.APIGroups, group) && slices.Contains(r.Resources, res) {
				return true
			}
		}
		return false
	}
	for _, want := range [][2]string{{"batch", "cronjobs"}, {"argoproj.io", "workflowtemplates"}, {"argoproj.io", "cronworkflows"}} {
		if !grants(want[0], want[1]) {
			t.Errorf("the controller ClusterRole does not grant %s in %s", want[1], want[0])
		}
	}
}

// The handshake may create Secrets in its own namespace only: the one-time
// break-glass hand-over and the Argo Workflows SSO account token.
func TestHandshakeCreatesSecretsOnlyInItsNamespace(t *testing.T) {
	docs, _ := renderClients(t)
	found := false
	for _, rb := range docsOfKind(docs, "RoleBinding") {
		subj := anyList(rb["subjects"])
		if len(subj) != 1 || dig(subj[0].(map[string]any), "name") != "officina-handshake" {
			continue
		}
		for _, r := range docsOfKind(docs, "Role") {
			if dig(r, "metadata", "name") != dig(rb, "roleRef", "name") || dig(r, "metadata", "namespace") != dig(rb, "metadata", "namespace") {
				continue
			}
			for _, rule := range anyList(r["rules"]) {
				m := rule.(map[string]any)
				if slices.Contains(strs(m["resources"]), "secrets") && slices.Contains(strs(m["verbs"]), "create") {
					if dig(r, "metadata", "namespace") != "officina-handshake" {
						t.Errorf("officina-handshake may create Secrets in %v", dig(r, "metadata", "namespace"))
					}
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("officina-handshake may not create Secrets in officina-handshake")
	}
}

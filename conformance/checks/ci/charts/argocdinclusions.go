// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ArgoCDInclusionsPath is the watch list of Argo CD's application controller,
// generated from the controller's ClusterRole files.
const ArgoCDInclusionsPath = "bootloader/tofu/stage3-foundation/values/argocd-resource-inclusions.yaml"

// argocdRoleFiles are the controller's ClusterRole files by watch-list
// section; stage 3 combines the same sections for the rules and the list.
var argocdRoleFiles = map[string]string{
	"base":              "argocd-clusterrole.yaml",
	"conformance":       "argocd-clusterrole-conformance.yaml",
	"readiness":         "argocd-clusterrole-readiness.yaml",
	"profile-minimum":   "argocd-clusterrole-profile-minimum.yaml",
	"profile-reference": "argocd-clusterrole-profile-reference.yaml",
	"profile-small":     "argocd-clusterrole-profile-small.yaml",
	"read":              "argocd-clusterrole-read.yaml",
}

// argocdKinds names the kind of every API group/resource the controller's
// ClusterRole files may grant; Argo CD's watch list matches kinds.
var argocdKinds = map[string]string{
	"/configmaps":      "ConfigMap",
	"/events":          "Event",
	"/namespaces":      "Namespace",
	"/pods":            "Pod",
	"/serviceaccounts": "ServiceAccount",
	"/services":        "Service",
	"admissionregistration.k8s.io/mutatingwebhookconfigurations":   "MutatingWebhookConfiguration",
	"admissionregistration.k8s.io/validatingwebhookconfigurations": "ValidatingWebhookConfiguration",
	"apiextensions.k8s.io/customresourcedefinitions":               "CustomResourceDefinition",
	"apiregistration.k8s.io/apiservices":                           "APIService",
	"apps/deployments":                                             "Deployment",
	"apps/replicasets":                                             "ReplicaSet",
	"argoproj.io/applications":                                     "Application",
	"argoproj.io/appprojects":                                      "AppProject",
	"argoproj.io/cronworkflows":                                    "CronWorkflow",
	"argoproj.io/eventbus":                                         "EventBus",
	"argoproj.io/eventsources":                                     "EventSource",
	"argoproj.io/sensors":                                          "Sensor",
	"argoproj.io/workflowtemplates":                                "WorkflowTemplate",
	"batch/cronjobs":                                               "CronJob",
	"batch/jobs":                                                   "Job",
	"ceph.rook.io/cephclients":                                     "CephClient",
	"ceph.rook.io/cephclusters":                                    "CephCluster",
	"ceph.rook.io/cephobjectstores":                                "CephObjectStore",
	"ceph.rook.io/cephobjectstoreusers":                            "CephObjectStoreUser",
	"cert-manager.io/certificates":                                 "Certificate",
	"cert-manager.io/clusterissuers":                               "ClusterIssuer",
	"cilium.io/ciliumnetworkpolicies":                              "CiliumNetworkPolicy",
	"discovery.k8s.io/endpointslices":                              "EndpointSlice",
	"external-secrets.io/clustersecretstores":                      "ClusterSecretStore",
	"external-secrets.io/externalsecrets":                          "ExternalSecret",
	"gateway.networking.k8s.io/httproutes":                         "HTTPRoute",
	"gateway.networking.k8s.io/referencegrants":                    "ReferenceGrant",
	"k8s.keycloak.org/keycloaks":                                   "Keycloak",
	"networking.k8s.io/networkpolicies":                            "NetworkPolicy",
	"policies.kyverno.io/generatingpolicies":                       "GeneratingPolicy",
	"policies.kyverno.io/imagevalidatingpolicies":                  "ImageValidatingPolicy",
	"policies.kyverno.io/mutatingpolicies":                         "MutatingPolicy",
	"policies.kyverno.io/validatingpolicies":                       "ValidatingPolicy",
	"policy/poddisruptionbudgets":                                  "PodDisruptionBudget",
	"postgresql.cnpg.io/clusters":                                  "Cluster",
	"rbac.authorization.k8s.io/clusterrolebindings":                "ClusterRoleBinding",
	"rbac.authorization.k8s.io/clusterroles":                       "ClusterRole",
	"rbac.authorization.k8s.io/rolebindings":                       "RoleBinding",
	"rbac.authorization.k8s.io/roles":                              "Role",
}

// ArgoCDInclusions renders the controller's watch list from its ClusterRole
// files: per section, one entry per API group with the kinds and resources
// it grants. A resource without a known kind is an error.
func ArgoCDInclusions(repoRoot string) ([]byte, error) {
	dir := filepath.Join(repoRoot, "bootloader", "tofu", "stage3-foundation", "values")
	sections := make([]string, 0, len(argocdRoleFiles))
	for s := range argocdRoleFiles {
		sections = append(sections, s)
	}
	sort.Strings(sections)
	var b strings.Builder
	b.WriteString("# SPDX-FileCopyrightText: 2026 The Officina SDV Authors\n")
	b.WriteString("# SPDX-License-Identifier: Apache-2.0\n#\n")
	b.WriteString("# Generated by make argocd-inclusions from the ClusterRole files of Argo CD's\n")
	b.WriteString("# application controller; do not edit. Argo CD watches only these kinds\n")
	b.WriteString("# (resource.inclusions); stage 3 combines the same sections as for the\n")
	b.WriteString("# controller's rules. ci.charts fails when this file is not current.\n")
	for _, s := range sections {
		data, err := os.ReadFile(filepath.Join(dir, argocdRoleFiles[s])) //nolint:gosec // a file of the checkout
		if err != nil {
			return nil, err
		}
		rules, err := ParseClusterRole(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", argocdRoleFiles[s], err)
		}
		byGroup := map[string][]string{}
		var groups []string
		for _, r := range rules {
			if _, ok := byGroup[r.APIGroup]; !ok {
				groups = append(groups, r.APIGroup)
			}
			byGroup[r.APIGroup] = append(byGroup[r.APIGroup], r.Resource)
		}
		sort.Strings(groups)
		if len(groups) == 0 {
			fmt.Fprintf(&b, "%s: []\n", s)
			continue
		}
		fmt.Fprintf(&b, "%s:\n", s)
		for _, g := range groups {
			resources := byGroup[g]
			sort.Strings(resources)
			kinds := make([]string, 0, len(resources))
			for _, r := range resources {
				k, ok := argocdKinds[g+"/"+r]
				if !ok {
					return nil, fmt.Errorf("%s grants %s/%s, whose kind the watch-list generator does not know; add it to argocdKinds", argocdRoleFiles[s], g, r)
				}
				kinds = append(kinds, k)
			}
			fmt.Fprintf(&b, "  - apiGroups: [%q]\n    kinds: [%s]\n    resources: [%s]\n", g, strings.Join(kinds, ", "), strings.Join(resources, ", "))
		}
	}
	return []byte(b.String()), nil
}

// ArgoCDInclusionsFindings reports a committed watch list that differs from
// the one generated from the ClusterRole files.
// A checkout with neither the watch list nor the read-only rule file (a test
// fixture of other parts of the check) has nothing to compare.
func ArgoCDInclusionsFindings(repoRoot string) ([]string, error) {
	_, listErr := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(ArgoCDInclusionsPath)))
	_, readErr := os.Stat(filepath.Join(repoRoot, "bootloader", "tofu", "stage3-foundation", "values", argocdRoleFiles["read"]))
	if os.IsNotExist(listErr) && os.IsNotExist(readErr) {
		return nil, nil
	}
	want, err := ArgoCDInclusions(repoRoot)
	if err != nil {
		return []string{err.Error()}, nil
	}
	got, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(ArgoCDInclusionsPath))) //nolint:gosec // a file of the checkout
	if err != nil {
		return []string{fmt.Sprintf("%s: %v; run make argocd-inclusions", ArgoCDInclusionsPath, err)}, nil
	}
	if string(got) != string(want) {
		return []string{fmt.Sprintf("%s is not current; run make argocd-inclusions", ArgoCDInclusionsPath)}, nil
	}
	return nil, nil
}

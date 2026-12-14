// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package policytests

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	yamlv3 "go.yaml.in/yaml/v3"
)

// restrictedDeployments are the add-on workloads in kube-system that must
// meet the "restricted" Pod Security profile.
var restrictedDeployments = []string{"coredns", "metrics-server"}

// addonFindings checks the rendered stage-1 add-on manifests.
func addonFindings(o Options, root string) []string {
	path := o.AddonManifests
	if path == "" {
		path = filepath.Join(root, ".tools", "addons", "rendered.yaml")
	}
	data, err := os.ReadFile(path) //nolint:gosec // rendered by make policy-tests
	if err != nil {
		return []string{fmt.Sprintf("stage-1 add-on manifests not rendered (%v); run make policy-tests", err)}
	}
	return CheckAddonManifests(data)
}

type object struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name      string            `yaml:"name"`
		Namespace string            `yaml:"namespace"`
		Labels    map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	RoleRef struct {
		Name string `yaml:"name"`
	} `yaml:"roleRef"`
	Spec struct {
		PodSelector *struct {
			MatchLabels map[string]string `yaml:"matchLabels"`
		} `yaml:"podSelector"`
		PolicyTypes []string `yaml:"policyTypes"`
		Ingress     []any    `yaml:"ingress"`
		Egress      []any    `yaml:"egress"`
		Template    struct {
			Spec podSpec `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type securityContext struct {
	RunAsNonRoot             *bool `yaml:"runAsNonRoot"`
	RunAsUser                *int  `yaml:"runAsUser"`
	Privileged               *bool `yaml:"privileged"`
	AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
	SeccompProfile           *struct {
		Type string `yaml:"type"`
	} `yaml:"seccompProfile"`
	Capabilities *struct {
		Add  []string `yaml:"add"`
		Drop []string `yaml:"drop"`
	} `yaml:"capabilities"`
}

type podSpec struct {
	HostNetwork     bool             `yaml:"hostNetwork"`
	HostPID         bool             `yaml:"hostPID"`
	HostIPC         bool             `yaml:"hostIPC"`
	SecurityContext *securityContext `yaml:"securityContext"`
	Containers      []struct {
		Name            string           `yaml:"name"`
		SecurityContext *securityContext `yaml:"securityContext"`
	} `yaml:"containers"`
	Volumes []map[string]any `yaml:"volumes"`
}

// restrictedViolations evaluates the "restricted" profile of a pod spec:
// non-root, RuntimeDefault or Localhost seccomp, no privilege escalation,
// all capabilities dropped (only NET_BIND_SERVICE added), not privileged, no
// host namespaces and no hostPath volumes.
func restrictedViolations(p podSpec) []string {
	var v []string
	if p.HostNetwork || p.HostPID || p.HostIPC {
		v = append(v, "host namespaces")
	}
	for _, vol := range p.Volumes {
		if _, ok := vol["hostPath"]; ok {
			v = append(v, "hostPath volume")
		}
	}
	pod := p.SecurityContext
	if pod == nil {
		pod = &securityContext{}
	}
	for _, c := range p.Containers {
		sc := c.SecurityContext
		if sc == nil {
			sc = &securityContext{}
		}
		nonRoot := (sc.RunAsNonRoot != nil && *sc.RunAsNonRoot) || (sc.RunAsNonRoot == nil && pod.RunAsNonRoot != nil && *pod.RunAsNonRoot)
		if !nonRoot {
			v = append(v, c.Name+": runAsNonRoot is not true")
		}
		if (sc.RunAsUser != nil && *sc.RunAsUser == 0) || (sc.RunAsUser == nil && pod.RunAsUser != nil && *pod.RunAsUser == 0) {
			v = append(v, c.Name+": runs as UID 0")
		}
		seccomp := sc.SeccompProfile
		if seccomp == nil {
			seccomp = pod.SeccompProfile
		}
		if seccomp == nil || (seccomp.Type != "RuntimeDefault" && seccomp.Type != "Localhost") {
			v = append(v, c.Name+": no RuntimeDefault seccomp profile")
		}
		if sc.Privileged != nil && *sc.Privileged {
			v = append(v, c.Name+": privileged")
		}
		if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
			v = append(v, c.Name+": allowPrivilegeEscalation is not false")
		}
		if sc.Capabilities == nil || !slices.Contains(sc.Capabilities.Drop, "ALL") {
			v = append(v, c.Name+": capabilities do not drop ALL")
		} else {
			for _, a := range sc.Capabilities.Add {
				if a != "NET_BIND_SERVICE" {
					v = append(v, c.Name+": adds capability "+a)
				}
			}
		}
	}
	return v
}

// CheckAddonManifests checks rendered stage-1 add-on manifests: no binding
// to cluster-admin; namespace cilium-secrets with the restricted label and
// a default-deny policy for ingress and egress; CoreDNS and metrics-server
// pod specs that meet "restricted".
func CheckAddonManifests(data []byte) []string {
	var findings []string
	dec := yamlv3.NewDecoder(bytes.NewReader(data))
	denyIngress, denyEgress := false, false
	seen := map[string]bool{}
	for {
		var o object
		err := dec.Decode(&o)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return append(findings, "add-on manifests are not YAML: "+err.Error())
		}
		switch o.Kind {
		case "ClusterRoleBinding", "RoleBinding":
			if o.RoleRef.Name == "cluster-admin" {
				findings = append(findings, fmt.Sprintf("%s %s binds cluster-admin", o.Kind, o.Metadata.Name))
			}
		case "Namespace":
			if o.Metadata.Name == "cilium-secrets" {
				if o.Metadata.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
					findings = append(findings, "namespace cilium-secrets lacks the restricted Pod Security label")
				}
				seen["cilium-secrets"] = true
			}
		case "NetworkPolicy":
			// A policy that selects every pod and allows nothing denies the
			// directions it names; one policy or one per direction.
			if o.Metadata.Namespace == "cilium-secrets" && o.Spec.PodSelector != nil && len(o.Spec.PodSelector.MatchLabels) == 0 &&
				len(o.Spec.Ingress) == 0 && len(o.Spec.Egress) == 0 {
				denyIngress = denyIngress || slices.Contains(o.Spec.PolicyTypes, "Ingress")
				denyEgress = denyEgress || slices.Contains(o.Spec.PolicyTypes, "Egress")
			}
		case "Deployment":
			if o.Metadata.Namespace == "kube-system" && slices.Contains(restrictedDeployments, o.Metadata.Name) {
				seen[o.Metadata.Name] = true
				for _, v := range restrictedViolations(o.Spec.Template.Spec) {
					findings = append(findings, fmt.Sprintf("Deployment kube-system/%s is not restricted: %s", o.Metadata.Name, v))
				}
			}
		}
	}
	if !seen["cilium-secrets"] {
		findings = append(findings, "namespace cilium-secrets is not rendered")
	} else if !denyIngress || !denyEgress {
		findings = append(findings, "namespace cilium-secrets has no default-deny policy for ingress and egress")
	}
	for _, d := range restrictedDeployments {
		if !seen[d] {
			findings = append(findings, "Deployment kube-system/"+d+" is not rendered")
		}
	}
	return findings
}

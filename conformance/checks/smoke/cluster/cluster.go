// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package cluster is the smoke check smoke.cluster: nodes, etcd members,
// system pods, the only allowed cluster-admin service account and the only
// allowed RKE2 HelmChart.
package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.cluster"

const (
	minNodes       = 3
	etcdMembers    = 3
	clusterAdmin   = "cluster-admin"
	allowedBinding = "ClusterRoleBinding/helm-kube-system-rke2-runtimeclasses"
	allowedSubject = "kube-system/helm-rke2-runtimeclasses"
	allowedChart   = "kube-system/rke2-runtimeclasses"
)

// Check is the registration of smoke.cluster.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// EtcdMember is the health of one etcd member.
type EtcdMember struct {
	Endpoint string `json:"endpoint"`
	Healthy  bool   `json:"healthy"`
}

// Source reads what the check needs from the cluster.
type Source interface {
	Nodes(ctx context.Context) ([]corev1.Node, error)
	EtcdMembers(ctx context.Context) ([]EtcdMember, error)
	Pods(ctx context.Context, namespace string) ([]corev1.Pod, error)
	ClusterRoleBindings(ctx context.Context) ([]rbacv1.ClusterRoleBinding, error)
	RoleBindings(ctx context.Context) ([]rbacv1.RoleBinding, error)
	// HelmCharts and HelmChartConfigs return "<namespace>/<name>" of every object.
	HelmCharts(ctx context.Context) ([]string, error)
	HelmChartConfigs(ctx context.Context) ([]string, error)
}

var newSource = func(env *checks.Env) (Source, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	return &KubeSource{Kube: k}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	var k *labkit.Kube
	if ks, ok := src.(*KubeSource); ok {
		k = ks.Kube
	}
	lab, err := labkit.LabOf(ctx, env, k)
	if err != nil {
		return checks.Report{}, err
	}
	return EvaluateLab(ctx, src, lab)
}

// The parts that do not apply on an existing cluster: its etcd, its
// administrator bindings and RKE2's HelmCharts are kind's, not the lab's.
var existingClusterParts = []string{"etcd", "helmCharts", "clusterAdminSubjects"}

// AdminSubject is a service account bound to cluster-admin.
type AdminSubject struct {
	Binding string `json:"binding"`
	Subject string `json:"subject"`
}

// Evaluate reads the cluster of a lab on servers and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	return EvaluateLab(ctx, src, checks.Lab{})
}

// settle bounds the wait for the cluster to converge after the stages' last
// changes (an add-on rollout, for example): the check reads the cluster
// again every poll until it passes or wait has passed, and the last reading
// decides.
var settle = struct{ wait, poll time.Duration }{wait: 2 * time.Minute, poll: 10 * time.Second}

// EvaluateLab reads the cluster and applies the pass rules that apply to
// the lab: on an existing cluster the etcd, HelmChart and cluster-admin
// parts are reported as not applicable and the rest decides. A failing
// reading is repeated until the cluster settles or the settling time ends.
func EvaluateLab(ctx context.Context, src Source, lab checks.Lab) (checks.Report, error) {
	deadline := time.Now().Add(settle.wait)
	for {
		rep, err := evaluateOnce(ctx, src, lab)
		if err != nil || rep.Verdict == checks.Pass || !time.Now().Before(deadline) {
			return rep, err
		}
		select {
		case <-ctx.Done():
			return rep, nil
		case <-time.After(settle.poll):
		}
	}
}

// evaluateOnce reads the cluster once and applies the pass rules.
func evaluateOnce(ctx context.Context, src Source, lab checks.Lab) (checks.Report, error) {
	if lab.ExistingCluster() {
		return evaluateExisting(ctx, src)
	}
	var p labkit.Problems
	nodes, err := src.Nodes(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	type nodeDetail struct {
		Name  string `json:"name"`
		Ready bool   `json:"ready"`
	}
	nodeDetails := []nodeDetail{}
	ready := 0
	for _, n := range nodes {
		r := labkit.NodeReady(n)
		if r {
			ready++
		}
		nodeDetails = append(nodeDetails, nodeDetail{n.Name, r})
	}
	if ready < minNodes {
		p.Addf("%d nodes Ready, want at least %d", ready, minNodes)
	}

	members, err := src.EtcdMembers(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	healthy := 0
	for _, m := range members {
		if m.Healthy {
			healthy++
		} else {
			p.Addf("etcd member %s is not healthy", m.Endpoint)
		}
	}
	if len(members) != etcdMembers || healthy != etcdMembers {
		p.Addf("%d etcd members, %d healthy, want %d healthy members", len(members), healthy, etcdMembers)
	}

	pods, err := src.Pods(ctx, "kube-system")
	if err != nil {
		return checks.Report{}, err
	}
	for _, pod := range pods {
		kind, _ := labkit.ControllerKind(pod)
		switch {
		case pod.DeletionTimestamp != nil:
			// Being deleted, the old pod of a rollout for example: its
			// replacement is judged.
		case kind == "Job":
			if pod.Status.Phase != corev1.PodSucceeded && !labkit.PodReady(pod) {
				p.Addf("kube-system pod %s of a Job is %s, want Succeeded", pod.Name, pod.Status.Phase)
			}
		case !labkit.PodReady(pod):
			p.Addf("kube-system pod %s is not Ready (%s)", pod.Name, pod.Status.Phase)
		}
	}

	subjects, err := adminSubjects(ctx, src)
	if err != nil {
		return checks.Report{}, err
	}
	if len(subjects) != 1 || subjects[0].Binding != allowedBinding || subjects[0].Subject != allowedSubject {
		p.Addf("service accounts bound to cluster-admin: %v, want exactly %s through %s", subjects, allowedSubject, allowedBinding)
	}

	charts, err := src.HelmCharts(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	sort.Strings(charts)
	if len(charts) != 1 || charts[0] != allowedChart {
		p.Addf("HelmCharts %v, want exactly %s", charts, allowedChart)
	}
	configs, err := src.HelmChartConfigs(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if len(configs) > 0 {
		p.Addf("HelmChartConfigs exist: %v", configs)
	}
	if charts == nil {
		charts = []string{}
	}
	return p.Report(map[string]any{
		"nodes":                nodeDetails,
		"etcdMembers":          members,
		"clusterAdminSubjects": subjects,
		"helmCharts":           charts,
	}), nil
}

// evaluateExisting checks the nodes and the kube-system pods of an existing
// cluster.
func evaluateExisting(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	nodes, err := src.Nodes(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	ready := 0
	type nodeDetail struct {
		Name  string `json:"name"`
		Ready bool   `json:"ready"`
	}
	details := []nodeDetail{}
	for _, n := range nodes {
		r := labkit.NodeReady(n)
		if r {
			ready++
		}
		details = append(details, nodeDetail{n.Name, r})
	}
	if ready < minNodes {
		p.Addf("%d nodes Ready, want at least %d", ready, minNodes)
	}
	pods, err := src.Pods(ctx, "kube-system")
	if err != nil {
		return checks.Report{}, err
	}
	for _, pod := range pods {
		if pod.DeletionTimestamp != nil {
			continue // being deleted; its replacement is judged
		}
		if kind, _ := labkit.ControllerKind(pod); kind == "Job" {
			if pod.Status.Phase != corev1.PodSucceeded && !labkit.PodReady(pod) {
				p.Addf("kube-system pod %s of a Job is %s, want Succeeded", pod.Name, pod.Status.Phase)
			}
			continue
		}
		if !labkit.PodReady(pod) {
			p.Addf("kube-system pod %s is not Ready (%s)", pod.Name, pod.Status.Phase)
		}
	}
	na := make([]checks.NotApplicablePart, 0, len(existingClusterParts))
	for _, part := range existingClusterParts {
		na = append(na, checks.NotApplicablePart{Part: part, Reason: checks.ReasonExistingCluster})
	}
	return p.Report(map[string]any{"nodes": details, "notApplicable": na}), nil
}

func adminSubjects(ctx context.Context, src Source) ([]AdminSubject, error) {
	out := []AdminSubject{}
	add := func(binding string, subs []rbacv1.Subject, defaultNS string) {
		for _, s := range subs {
			if s.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			ns := s.Namespace
			if ns == "" {
				ns = defaultNS
			}
			out = append(out, AdminSubject{Binding: binding, Subject: ns + "/" + s.Name})
		}
	}
	crbs, err := src.ClusterRoleBindings(ctx)
	if err != nil {
		return nil, err
	}
	for _, b := range crbs {
		if b.RoleRef.Kind == "ClusterRole" && b.RoleRef.Name == clusterAdmin {
			add("ClusterRoleBinding/"+b.Name, b.Subjects, "")
		}
	}
	rbs, err := src.RoleBindings(ctx)
	if err != nil {
		return nil, err
	}
	for _, b := range rbs {
		if b.RoleRef.Kind == "ClusterRole" && b.RoleRef.Name == clusterAdmin {
			add("RoleBinding/"+b.Namespace+"/"+b.Name, b.Subjects, b.Namespace)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Binding+out[i].Subject < out[j].Binding+out[j].Subject })
	return out, nil
}

// KubeSource reads the cluster through the Kubernetes API.
type KubeSource struct {
	Kube *labkit.Kube
}

// Nodes lists the nodes.
func (s *KubeSource) Nodes(ctx context.Context) ([]corev1.Node, error) {
	l, err := s.Kube.Core.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	return l.Items, nil
}

// Pods lists the pods of a namespace.
func (s *KubeSource) Pods(ctx context.Context, ns string) ([]corev1.Pod, error) {
	return s.Kube.Pods(ctx, ns)
}

// ClusterRoleBindings lists every ClusterRoleBinding.
func (s *KubeSource) ClusterRoleBindings(ctx context.Context) ([]rbacv1.ClusterRoleBinding, error) {
	l, err := s.Kube.Core.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	return l.Items, nil
}

// RoleBindings lists every RoleBinding of every namespace.
func (s *KubeSource) RoleBindings(ctx context.Context) ([]rbacv1.RoleBinding, error) {
	l, err := s.Kube.Core.RbacV1().RoleBindings("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	return l.Items, nil
}

// HelmCharts lists every RKE2 HelmChart.
func (s *KubeSource) HelmCharts(ctx context.Context) ([]string, error) {
	return s.Kube.Names(ctx, labkit.HelmChartGVR)
}

// HelmChartConfigs lists every RKE2 HelmChartConfig.
func (s *KubeSource) HelmChartConfigs(ctx context.Context) ([]string, error) {
	return s.Kube.Names(ctx, labkit.HelmChartConfigGVR)
}

// etcdctl paths of the RKE2 etcd client certificate.
var etcdctl = []string{
	"etcdctl",
	"--cacert=/var/lib/rancher/rke2/server/tls/etcd/server-ca.crt",
	"--cert=/var/lib/rancher/rke2/server/tls/etcd/server-client.crt",
	"--key=/var/lib/rancher/rke2/server/tls/etcd/server-client.key",
	"endpoint", "health", "--cluster", "-w", "json",
}

// EtcdMembers asks one running etcd static pod for the health of every
// member of the cluster.
func (s *KubeSource) EtcdMembers(ctx context.Context) ([]EtcdMember, error) {
	pods, err := s.Kube.Pods(ctx, "kube-system")
	if err != nil {
		return nil, err
	}
	for _, p := range pods {
		if !strings.HasPrefix(p.Name, "etcd-") || !labkit.PodReady(p) {
			continue
		}
		out, _, err := s.Kube.Exec(ctx, "kube-system", p.Name, "etcd", etcdctl)
		if err != nil && len(out) == 0 {
			return nil, fmt.Errorf("etcd health from %s: %w", p.Name, err)
		}
		return ParseEndpointHealth(out)
	}
	return nil, errors.New("no running etcd pod in kube-system")
}

// ParseEndpointHealth parses "etcdctl endpoint health -w json".
func ParseEndpointHealth(data []byte) ([]EtcdMember, error) {
	var raw []struct {
		Endpoint string `json:"endpoint"`
		Health   bool   `json:"health"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("etcd endpoint health: %w", err)
	}
	out := make([]EtcdMember, 0, len(raw))
	for _, r := range raw {
		out = append(out, EtcdMember{Endpoint: r.Endpoint, Healthy: r.Health})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Endpoint < out[j].Endpoint })
	return out, nil
}

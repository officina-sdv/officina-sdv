// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package pss is the smoke check smoke.pss: every namespace enforces the
// restricted Pod Security profile except the listed exception namespaces,
// whose pods each belong to a declared component placed as declared, or meet
// restricted.
package pss

import (
	"context"
	"sort"
	"sync"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.pss"

// Check is the registration of smoke.pss.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

const (
	enforceLabel = "pod-security.kubernetes.io/enforce"
	poolLabel    = "officina-sdv.github.io/pool"
	restricted   = "restricted"
)

// Source reads what the check needs from the cluster.
type Source interface {
	// Namespaces maps every namespace to its enforce label.
	Namespaces(ctx context.Context) (map[string]string, error)
	Pods(ctx context.Context, namespace string) ([]corev1.Pod, error)
	// ReplicaSets maps each ReplicaSet of the namespace to its Deployment.
	ReplicaSets(ctx context.Context, namespace string) (map[string]string, error)
	// NodePools maps each node to its pool.
	NodePools(ctx context.Context) (map[string]string, error)
	// DryRunRestricted sets enforce=restricted on the namespace in a
	// server-side dry-run and returns the warnings.
	DryRunRestricted(ctx context.Context, namespace string) ([]string, error)
}

var newSource = func(env *checks.Env) (Source, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	return &KubeSource{Kube: k}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	exc, err := labkit.LoadBootstrapExceptions(env.RepoRoot)
	if err != nil {
		return checks.Report{}, err
	}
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
	return EvaluateLab(ctx, src, exc, lab)
}

// PartClusterNamespaceLabels is the part that does not apply on an existing
// cluster: the Pod Security labels of the namespaces the cluster creates
// itself are the cluster's, not the lab's.
const PartClusterNamespaceLabels = "clusterNamespaceLabels"

// clusterNamespaces are the namespaces Kubernetes creates itself.
var clusterNamespaces = map[string]bool{"default": true, "kube-node-lease": true, "kube-public": true, "kube-system": true}

// NamespaceDetail is the result of one namespace.
type NamespaceDetail struct {
	Name           string            `json:"name"`
	Enforce        string            `json:"enforce"`
	Exception      bool              `json:"exception"`
	Reason         string            `json:"reason,omitempty"`
	Components     []ComponentResult `json:"components,omitempty"`
	UndeclaredPods []UndeclaredPod   `json:"undeclaredPods,omitempty"`
	DryRunWarnings []string          `json:"dryRunWarnings,omitempty"`
}

// Components converts the exception list's components of a namespace.
func Components(e *labkit.PodSecurityException) []Component {
	out := make([]Component, 0, len(e.Components))
	for _, c := range e.Components {
		out = append(out, Component{
			Name: c.Name, OwnerKind: c.Pods.OwnerKind, Names: c.Pods.Names, Match: c.Pods.Match,
			Nodes: c.Placement.Nodes, NodePool: c.Placement.NodePool, Successor: c.Placement.Successor,
		})
	}
	return out
}

// Evaluate checks every namespace's enforce level and every exception
// namespace's pods of a lab on servers.
func Evaluate(ctx context.Context, src Source, exc *labkit.BootstrapExceptions) (checks.Report, error) {
	return EvaluateLab(ctx, src, exc, checks.Lab{})
}

// EvaluateLab checks every namespace's enforce level and every exception
// namespace's pods. On an existing cluster the enforce level of the
// cluster's own namespaces is reported as not applicable; their pods must
// still meet restricted (or, in an exception namespace, belong to a declared
// component).
func EvaluateLab(ctx context.Context, src Source, exc *labkit.BootstrapExceptions, lab checks.Lab) (checks.Report, error) {
	var p labkit.Problems
	nss, err := src.Namespaces(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	pools, err := src.NodePools(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	names := make([]string, 0, len(nss))
	for n := range nss {
		names = append(names, n)
	}
	sort.Strings(names)
	details := []NamespaceDetail{}
	for _, n := range names {
		d := NamespaceDetail{Name: n, Enforce: nss[n]}
		clusters := lab.ExistingCluster() && clusterNamespaces[n]
		e := exc.PodSecurityFor(n)
		if e == nil {
			switch {
			case clusters && d.Enforce != restricted:
				// Not the lab's label: no pod of the namespace may fail
				// restricted instead.
				warnings, err := src.DryRunRestricted(ctx, n)
				if err != nil {
					return checks.Report{}, err
				}
				for _, w := range warnings {
					p.Addf("%s: %s", n, w)
				}
				d.DryRunWarnings = warnings
			case d.Enforce != restricted:
				p.Addf("namespace %s enforces %q, want restricted", n, d.Enforce)
			}
			details = append(details, d)
			continue
		}
		d.Exception, d.Reason = true, e.Reason
		if d.Enforce != e.Level && !clusters {
			p.Addf("exception namespace %s enforces %q, want its listed level %q", n, d.Enforce, e.Level)
		}
		pods, err := src.Pods(ctx, n)
		if err != nil {
			return checks.Report{}, err
		}
		rs, err := src.ReplicaSets(ctx, n)
		if err != nil {
			return checks.Report{}, err
		}
		warnings, err := src.DryRunRestricted(ctx, n)
		if err != nil {
			return checks.Report{}, err
		}
		r := MatchNamespace(Input{Namespace: n, Components: Components(e), Pods: pods, ReplicaSets: rs, NodePools: pools, DryRunWarnings: warnings})
		for _, prob := range r.Problems {
			p.Addf("%s: %s", n, prob)
		}
		d.Components, d.UndeclaredPods, d.DryRunWarnings = r.Components, r.UndeclaredPods, r.DryRunWarnings
		details = append(details, d)
	}
	for _, e := range exc.PodSecurity {
		if _, ok := nss[e.Namespace]; !ok {
			p.Addf("exception namespace %s does not exist", e.Namespace)
		}
	}
	out := map[string]any{"namespaces": details}
	if lab.ExistingCluster() {
		out["notApplicable"] = []checks.NotApplicablePart{{Part: PartClusterNamespaceLabels, Reason: checks.ReasonExistingCluster}}
	}
	return p.Report(out), nil
}

// KubeSource reads the cluster through the Kubernetes API.
type KubeSource struct {
	Kube *labkit.Kube
}

// Namespaces maps every namespace to its enforce label.
func (s *KubeSource) Namespaces(ctx context.Context) (map[string]string, error) {
	l, err := s.Kube.Core.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, n := range l.Items {
		out[n.Name] = n.Labels[enforceLabel]
	}
	return out, nil
}

// Pods lists the pods of a namespace, completed ones included.
func (s *KubeSource) Pods(ctx context.Context, ns string) ([]corev1.Pod, error) {
	return s.Kube.Pods(ctx, ns)
}

// ReplicaSets maps each ReplicaSet to its controlling Deployment.
func (s *KubeSource) ReplicaSets(ctx context.Context, ns string) (map[string]string, error) {
	l, err := s.Kube.Core.AppsV1().ReplicaSets(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	return replicaSetOwners(l.Items), nil
}

func replicaSetOwners(items []appsv1.ReplicaSet) map[string]string {
	out := map[string]string{}
	for _, rs := range items {
		for _, o := range rs.OwnerReferences {
			if o.Kind == "Deployment" && o.Controller != nil && *o.Controller {
				out[rs.Name] = o.Name
			}
		}
	}
	return out
}

// NodePools maps each node to its pool label.
func (s *KubeSource) NodePools(ctx context.Context) (map[string]string, error) {
	l, err := s.Kube.Core.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, n := range l.Items {
		out[n.Name] = n.Labels[poolLabel]
	}
	return out, nil
}

type warningCollector struct {
	mu       sync.Mutex
	warnings []string
}

func (w *warningCollector) HandleWarningHeader(_ int, _ string, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.warnings = append(w.warnings, text)
}

// DryRunRestricted patches the namespace's enforce label to restricted in a
// server-side dry-run and collects the Pod Security warnings.
func (s *KubeSource) DryRunRestricted(ctx context.Context, ns string) ([]string, error) {
	if s.Kube.REST == nil {
		return nil, nil
	}
	cfg := rest.CopyConfig(s.Kube.REST)
	w := &warningCollector{}
	cfg.WarningHandler = w
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	patch := []byte(`{"metadata":{"labels":{"` + enforceLabel + `":"restricted"}}}`)
	if _, err := cs.CoreV1().Namespaces().Patch(ctx, ns, types.MergePatchType, patch, metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}}); err != nil {
		return nil, err
	}
	return w.warnings, nil
}

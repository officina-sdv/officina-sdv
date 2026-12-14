// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package pss

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	psaapi "k8s.io/pod-security-admission/api"
	"k8s.io/pod-security-admission/policy"
)

// Placements of an exempt component (bootstrap-exceptions.yaml).
const (
	PlacementShared    = "shared"
	PlacementDedicated = "dedicated"
	PlacementNodeLevel = "node-level"
)

// Owner kinds of a component's pod matcher.
const (
	OwnerDaemonSet   = "DaemonSet"
	OwnerDeployment  = "Deployment"
	OwnerStatefulSet = "StatefulSet"
	OwnerJob         = "Job"
	OwnerStaticPod   = "StaticPod"
	OwnerBarePod     = "BarePod"
)

// Pools are the node pools of the scheme.
var Pools = map[string]bool{
	"platform": true, "storage": true, "build": true, "rbe": true,
	"vecu": true, "sim": true, "rt-hil": true, "ai": true,
}

// kubeSystem is the only namespace where a node-level placement is allowed.
const kubeSystem = "kube-system"

// clusterVersion is the Kubernetes minor version of the lab (RKE2 in the
// component lock); pods are evaluated against restricted at this version.
var clusterVersion = psaapi.MajorMinorVersion(1, 36)

// Component is an exempt component of a Pod Security exception namespace.
type Component struct {
	Name      string
	OwnerKind string
	Names     []string
	Match     string // exact or prefix
	Nodes     string // shared, dedicated or node-level
	NodePool  string
	Successor string
}

// Input is what the matching needs for one exception namespace.
type Input struct {
	Namespace  string
	Components []Component
	Pods       []corev1.Pod
	// ReplicaSets maps a ReplicaSet name to the Deployment that owns it.
	ReplicaSets map[string]string
	// NodePools maps a node name to its pool.
	NodePools map[string]string
	// DryRunWarnings are the warnings of a server-side dry-run that sets the
	// namespace's enforce level to restricted.
	DryRunWarnings []string
}

// Placement is the declared placement of a component.
type Placement struct {
	Nodes     string `json:"nodes"`
	NodePool  string `json:"nodePool,omitempty"`
	Successor string `json:"successor,omitempty"`
}

// ComponentResult is the result of one component.
type ComponentResult struct {
	Name             string    `json:"name"`
	Placement        Placement `json:"placement"`
	Pods             []string  `json:"pods"`
	PodsNotDaemonSet []string  `json:"podsNotDaemonSet"`
	PodsOutsidePool  []string  `json:"podsOutsidePool"`
}

// UndeclaredPod is a pod that matches no component, with the restricted
// checks it violates.
type UndeclaredPod struct {
	Pod                  string   `json:"pod"`
	RestrictedViolations []string `json:"restrictedViolations"`
}

// NamespaceResult is the matching result of one exception namespace.
type NamespaceResult struct {
	Name           string            `json:"name"`
	Components     []ComponentResult `json:"components"`
	UndeclaredPods []UndeclaredPod   `json:"undeclaredPods"`
	DryRunWarnings []string          `json:"dryRunWarnings"`
	Problems       []string          `json:"-"`
}

// Passed reports whether the namespace has no problem.
func (r NamespaceResult) Passed() bool { return len(r.Problems) == 0 }

// podOwner is the workload that owns a pod.
type podOwner struct {
	kind string // one of the Owner* kinds, or the raw kind of another owner
	name string
}

// ownerOf resolves a pod's controlling workload: Deployment through its
// ReplicaSet, static pods through their Node owner (the pod name without the
// "-<node>" suffix), and pods without owner as bare pods.
func ownerOf(p corev1.Pod, replicaSets map[string]string) podOwner {
	for _, ref := range p.OwnerReferences {
		if ref.Controller != nil && !*ref.Controller {
			continue
		}
		switch ref.Kind {
		case "ReplicaSet":
			if d, ok := replicaSets[ref.Name]; ok {
				return podOwner{OwnerDeployment, d}
			}
			return podOwner{"ReplicaSet", ref.Name}
		case "Node":
			return podOwner{OwnerStaticPod, strings.TrimSuffix(p.Name, "-"+ref.Name)}
		default:
			return podOwner{ref.Kind, ref.Name}
		}
	}
	return podOwner{OwnerBarePod, p.Name}
}

func (c Component) matchesName(name string) bool {
	for _, n := range c.Names {
		if c.Match == "prefix" && strings.HasPrefix(name, n) || c.Match != "prefix" && name == n {
			return true
		}
	}
	return false
}

// matches reports whether a pod's owner belongs to the component. A
// node-level component matches by name only, so that a pod of another kind
// is reported as not owned by a DaemonSet instead of passing unnoticed.
func (c Component) matches(o podOwner) bool {
	if !c.matchesName(o.name) {
		return false
	}
	return c.Nodes == PlacementNodeLevel || o.kind == c.OwnerKind
}

// placementProblem checks a component's declared placement.
func placementProblem(ns string, c Component) string {
	switch c.Nodes {
	case PlacementShared:
		if c.Successor == "" {
			return "shared placement without a successor"
		}
		if !Pools[c.Successor] && c.Successor != "control-plane" {
			return fmt.Sprintf("successor %q is neither a node pool nor the control-plane node role", c.Successor)
		}
	case PlacementDedicated:
		if !Pools[c.NodePool] {
			return fmt.Sprintf("dedicated placement without a node pool of the scheme (%q)", c.NodePool)
		}
	case PlacementNodeLevel:
		if c.OwnerKind != OwnerDaemonSet || ns != kubeSystem {
			return "node-level placement is only allowed for a DaemonSet in kube-system"
		}
	default:
		return fmt.Sprintf("no valid placement (%q)", c.Nodes)
	}
	return ""
}

var evaluator = mustEvaluator()

func mustEvaluator() policy.Evaluator {
	e, err := policy.NewEvaluator(policy.DefaultChecks(), &clusterVersion)
	if err != nil {
		panic(err)
	}
	return e
}

// RestrictedViolations evaluates a pod against the restricted profile at the
// cluster's version and returns the forbidden reasons with their details.
func RestrictedViolations(p corev1.Pod) []string {
	lv := psaapi.LevelVersion{Level: psaapi.LevelRestricted, Version: clusterVersion}
	agg := policy.AggregateCheckResults(evaluator.EvaluatePod(lv, &p.ObjectMeta, &p.Spec))
	out := []string{}
	for i, reason := range agg.ForbiddenReasons {
		if d := agg.ForbiddenDetails[i]; d != "" {
			reason += " (" + d + ")"
		}
		out = append(out, reason)
	}
	return out
}

// MatchNamespace matches every pod of an exception namespace to its declared
// component, checks each component's placement, evaluates every other pod
// against restricted and checks that the dry-run warnings name only pods of
// declared components.
func MatchNamespace(in Input) NamespaceResult {
	r := NamespaceResult{Name: in.Namespace, Components: []ComponentResult{}, UndeclaredPods: []UndeclaredPod{}, DryRunWarnings: []string{}}
	byName := map[string]*ComponentResult{}
	for _, c := range in.Components {
		r.Components = append(r.Components, ComponentResult{
			Name:      c.Name,
			Placement: Placement{Nodes: c.Nodes, NodePool: c.NodePool, Successor: c.Successor},
			Pods:      []string{}, PodsNotDaemonSet: []string{}, PodsOutsidePool: []string{},
		})
		if p := placementProblem(in.Namespace, c); p != "" {
			r.Problems = append(r.Problems, fmt.Sprintf("component %s: %s", c.Name, p))
		}
	}
	for i := range r.Components {
		byName[r.Components[i].Name] = &r.Components[i]
	}
	declaredPods := map[string]bool{}
	pods := append([]corev1.Pod(nil), in.Pods...)
	sort.Slice(pods, func(i, j int) bool { return pods[i].Name < pods[j].Name })
	for _, p := range pods {
		o := ownerOf(p, in.ReplicaSets)
		var comp *Component
		for i := range in.Components {
			if in.Components[i].matches(o) {
				comp = &in.Components[i]
				break
			}
		}
		if comp == nil {
			v := RestrictedViolations(p)
			r.UndeclaredPods = append(r.UndeclaredPods, UndeclaredPod{Pod: p.Name, RestrictedViolations: v})
			if len(v) > 0 {
				r.Problems = append(r.Problems, fmt.Sprintf("pod %s matches no declared component and violates restricted: %s", p.Name, strings.Join(v, "; ")))
			}
			continue
		}
		declaredPods[p.Name] = true
		res := byName[comp.Name]
		res.Pods = append(res.Pods, p.Name)
		switch comp.Nodes {
		case PlacementNodeLevel:
			if o.kind != OwnerDaemonSet {
				res.PodsNotDaemonSet = append(res.PodsNotDaemonSet, p.Name)
				r.Problems = append(r.Problems, fmt.Sprintf("pod %s of node-level component %s is owned by %s, not a DaemonSet", p.Name, comp.Name, o.kind))
			}
		case PlacementDedicated:
			if in.NodePools[p.Spec.NodeName] != comp.NodePool {
				res.PodsOutsidePool = append(res.PodsOutsidePool, p.Name)
				r.Problems = append(r.Problems, fmt.Sprintf("pod %s of dedicated component %s runs on node %q outside pool %s", p.Name, comp.Name, p.Spec.NodeName, comp.NodePool))
			}
		}
	}
	for _, w := range ParseDryRunWarnings(in.DryRunWarnings) {
		if !declaredPods[w.Pod] {
			r.Problems = append(r.Problems, fmt.Sprintf("dry-run warning names pod %s, which belongs to no declared component", w.Pod))
		}
	}
	r.DryRunWarnings = append(r.DryRunWarnings, in.DryRunWarnings...)
	return r
}

// DryRunWarning is one parsed Pod Security warning of a dry-run.
type DryRunWarning struct {
	Pod        string
	OtherPods  int
	Violations []string
}

var warningLine = regexp.MustCompile(`^([a-z0-9][-a-z0-9.]*)(?: \(and (\d+) other pods?\))?: (.+)$`)

// splitViolations splits a violation list at commas outside quotes.
func splitViolations(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
			cur.WriteRune(r)
		case r == ',' && !quoted:
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		out = append(out, t)
	}
	return out
}

// ParseDryRunWarnings parses the Pod Security warnings of a dry-run that
// sets enforce=restricted. The header line ("existing pods in namespace ...")
// is skipped; each other line names a pod, how many other pods share its
// violations, and the violations.
func ParseDryRunWarnings(warnings []string) []DryRunWarning {
	var out []DryRunWarning
	for _, w := range warnings {
		m := warningLine.FindStringSubmatch(strings.TrimSpace(w))
		if m == nil {
			continue
		}
		others := 0
		if m[2] != "" {
			others, _ = strconv.Atoi(m[2])
		}
		out = append(out, DryRunWarning{Pod: m[1], OtherPods: others, Violations: splitViolations(m[3])})
	}
	return out
}

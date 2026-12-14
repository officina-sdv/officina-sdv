// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package netpol is the smoke check smoke.netpol: every namespace has
// default-deny ingress and egress policies, an allowed flow works and a flow
// that no policy opens times out.
package netpol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/foundationonly"
)

// Name is the public name of the check.
const Name = "smoke.netpol"

// Check is the registration of smoke.netpol.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// Namespaces are the namespaces of the platform; each must exist.
var Namespaces = []string{
	"kube-system", "default", "kube-public", "kube-node-lease", "cilium-secrets",
	"local-path-storage", "cert-manager", "officina-gateway", "officina-system",
	"openbao", "harbor", "external-secrets", "argocd", "officina-sweeper",
	"kyverno", "officina-handshake", "officina-workflows", "officina-smoke",
	"cnpg-system", "rook-ceph-operator", "rook-ceph", "keycloak", "kueue-system",
	"argo-events", "argo-workflows", "officina-audit-collector",
}

// Probe ports of the smoke chart's probe server.
const (
	AllowedPort = 8080
	DeniedPort  = 8081
)

// ProbeResult is the outcome of one connection attempt between the probe pods.
type ProbeResult struct {
	Port      int  `json:"port"`
	Connected bool `json:"connected"`
	TimedOut  bool `json:"timedOut"`
}

// Source reads the policies and runs the probes.
type Source interface {
	Namespaces(ctx context.Context) ([]string, error)
	Policies(ctx context.Context, namespace string) ([]networkingv1.NetworkPolicy, error)
	Probe(ctx context.Context, port int) (ProbeResult, error)
}

var newSource = func(env *checks.Env) (Source, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	return KubeSource{Kube: k}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	var k *labkit.Kube
	if ks, ok := src.(KubeSource); ok {
		k = ks.Kube
	}
	lab, err := labkit.LabOf(ctx, env, k)
	if err != nil {
		return checks.Report{}, err
	}
	l, err := labkit.LoadLock(env.RepoRoot)
	if err != nil {
		return checks.Report{}, err
	}
	return EvaluateWith(ctx, src, lab, Options{SweeperLocked: foundationonly.SweeperLocked(l)})
}

// sweeperNamespace exists only on a lab whose lock has the sweeper's image.
const sweeperNamespace = "officina-sweeper"

// Options are what the lab's lock decides about the expected namespaces.
type Options struct {
	// SweeperLocked is set when the lock has the sweeper's image.
	SweeperLocked bool
}

// PartKubeSystem is the part that does not apply on an existing cluster: the
// default-deny policies of kube-system, which belongs to the cluster there,
// not to the lab.
const PartKubeSystem = "kube-system"

// Namespace is the result of one namespace.
type Namespace struct {
	Name               string `json:"name"`
	DefaultDenyIngress bool   `json:"defaultDenyIngress"`
	DefaultDenyEgress  bool   `json:"defaultDenyEgress"`
	PolicyDigest       string `json:"policyDigest"`
}

func hasType(p networkingv1.NetworkPolicy, t networkingv1.PolicyType) bool {
	for _, x := range p.Spec.PolicyTypes {
		if x == t {
			return true
		}
	}
	return false
}

// DefaultDeny reports whether a policy selects every pod of its namespace
// and allows no traffic in the given direction.
func DefaultDeny(p networkingv1.NetworkPolicy, t networkingv1.PolicyType) bool {
	if len(p.Spec.PodSelector.MatchLabels) != 0 || len(p.Spec.PodSelector.MatchExpressions) != 0 || !hasType(p, t) {
		return false
	}
	if t == networkingv1.PolicyTypeIngress {
		return len(p.Spec.Ingress) == 0
	}
	return len(p.Spec.Egress) == 0
}

func digest(policies []networkingv1.NetworkPolicy) string {
	sort.Slice(policies, func(i, j int) bool { return policies[i].Name < policies[j].Name })
	h := sha256.New()
	for _, p := range policies {
		spec, _ := json.Marshal(p.Spec)
		fmt.Fprintf(h, "%s\n%s\n", p.Name, spec)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Evaluate checks every namespace's policies and the two probe flows of a
// lab on servers.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	return EvaluateLab(ctx, src, checks.Lab{})
}

// EvaluateLab checks a lab whose lock has the sweeper's image.
func EvaluateLab(ctx context.Context, src Source, lab checks.Lab) (checks.Report, error) {
	return EvaluateWith(ctx, src, lab, Options{SweeperLocked: true})
}

// settle bounds the wait for policies that the admission controller
// generates in the background (the default-deny policies of namespaces that
// existed before its policy): the check reads again every poll until it
// passes or wait has passed, and the last reading decides.
var settle = struct{ wait, poll time.Duration }{wait: 2 * time.Minute, poll: 10 * time.Second}

// EvaluateWith checks every namespace's policies and the two probe flows. On
// an existing cluster the default-deny policies of kube-system are reported
// as not applicable; every other namespace still needs them. The sweeper's
// namespace is expected only while the lock has its image. A failing reading
// is repeated until it passes or the settling time ends.
func EvaluateWith(ctx context.Context, src Source, lab checks.Lab, o Options) (checks.Report, error) {
	deadline := time.Now().Add(settle.wait)
	for {
		rep, err := evaluateOnce(ctx, src, lab, o)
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

// evaluateOnce reads the policies and runs the probes once.
func evaluateOnce(ctx context.Context, src Source, lab checks.Lab, o Options) (checks.Report, error) {
	var p labkit.Problems
	present, err := src.Namespaces(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	have := map[string]bool{}
	for _, n := range present {
		have[n] = true
	}
	for _, n := range Namespaces {
		if !have[n] && (n != sweeperNamespace || o.SweeperLocked) {
			p.Addf("namespace %s does not exist", n)
		}
	}
	sort.Strings(present)
	results := []Namespace{}
	for _, n := range present {
		pols, err := src.Policies(ctx, n)
		if err != nil {
			return checks.Report{}, err
		}
		r := Namespace{Name: n, PolicyDigest: digest(pols)}
		for _, pol := range pols {
			r.DefaultDenyIngress = r.DefaultDenyIngress || DefaultDeny(pol, networkingv1.PolicyTypeIngress)
			r.DefaultDenyEgress = r.DefaultDenyEgress || DefaultDeny(pol, networkingv1.PolicyTypeEgress)
		}
		results = append(results, r)
		if lab.ExistingCluster() && n == "kube-system" {
			continue
		}
		if !r.DefaultDenyIngress {
			p.Addf("namespace %s has no default-deny ingress policy", n)
		}
		if !r.DefaultDenyEgress {
			p.Addf("namespace %s has no default-deny egress policy", n)
		}
	}
	allowed, err := src.Probe(ctx, AllowedPort)
	if err != nil {
		return checks.Report{}, err
	}
	denied, err := src.Probe(ctx, DeniedPort)
	if err != nil {
		return checks.Report{}, err
	}
	if !allowed.Connected {
		p.Addf("the allowed probe flow on port %d failed", AllowedPort)
	}
	if denied.Connected || !denied.TimedOut {
		p.Addf("the disallowed probe flow on port %d did not time out (connected %t)", DeniedPort, denied.Connected)
	}
	details := map[string]any{"namespaces": results, "allowedProbe": allowed, "deniedProbe": denied}
	if lab.ExistingCluster() {
		details["notApplicable"] = []checks.NotApplicablePart{{Part: PartKubeSystem, Reason: checks.ReasonExistingCluster}}
	}
	return p.Report(details), nil
}

// KubeSource reads the cluster and runs the probes from the smoke chart's
// client pod.
type KubeSource struct {
	Kube *labkit.Kube
}

// Namespaces lists every namespace.
func (s KubeSource) Namespaces(ctx context.Context) ([]string, error) {
	l, err := s.Kube.Core.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(l.Items))
	for _, n := range l.Items {
		out = append(out, n.Name)
	}
	return out, nil
}

// Policies lists the NetworkPolicies of a namespace.
func (s KubeSource) Policies(ctx context.Context, ns string) ([]networkingv1.NetworkPolicy, error) {
	l, err := s.Kube.Core.NetworkingV1().NetworkPolicies(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	return l.Items, nil
}

// curl exit status for an operation timeout.
const curlTimeout = 28

// Probe runs curl in the client pod against the probe server on one port.
func (s KubeSource) Probe(ctx context.Context, port int) (ProbeResult, error) {
	pods, err := s.Kube.Core.CoreV1().Pods("officina-smoke").List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=smoke-probe-client"})
	if err != nil {
		return ProbeResult{}, err
	}
	for _, pod := range pods.Items {
		if !labkit.PodReady(pod) {
			continue
		}
		cmd := []string{"curl", "-sS", "-o", "/dev/null", "-m", "5", fmt.Sprintf("http://smoke-probe-server:%d/", port)}
		_, _, err := s.Kube.Exec(ctx, "officina-smoke", pod.Name, "client", cmd)
		if err == nil {
			return ProbeResult{Port: port, Connected: true}, nil
		}
		var code interface{ ExitStatus() int }
		if errors.As(err, &code) {
			return ProbeResult{Port: port, TimedOut: code.ExitStatus() == curlTimeout}, nil
		}
		return ProbeResult{}, err
	}
	return ProbeResult{}, errors.New("no ready smoke-probe-client pod in officina-smoke")
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package foundationonly is the smoke check smoke.foundation-only: the
// infrastructure layer installed exactly the foundation components, and
// everything else comes from GitOps.
package foundationonly

import (
	"context"
	"fmt"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.foundation-only"

// Check is the registration of smoke.foundation-only.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// Component is one component installed by the infrastructure layer.
type Component struct {
	Name  string `json:"name"`
	Stage string `json:"stage"`
}

// Allowed is the exact set of components the infrastructure layer may
// install: the cluster add-ons (stage 1), the cluster infrastructure
// (stage 2) and the foundation services with the root application (stage 3).
var Allowed = []Component{
	{"cilium", "stage1"}, {"coredns", "stage1"}, {"metrics-server", "stage1"},
	{"cert-manager", "stage2"}, {"local-path-provisioner", "stage2"},
	{"argocd", "stage3"}, {"external-secrets", "stage3"}, {"harbor", "stage3"},
	{"officina-sdv", "stage3"}, {"officina-sweeper", "stage3"}, {"openbao", "stage3"},
}

// Labelled is an object carrying the deployer's inventory label.
type Labelled struct {
	Kind, Namespace, Name string
	Labels                map[string]string
}

// Source lists the workloads and applications carrying the deployer's
// inventory label.
type Source interface {
	Labelled(ctx context.Context) ([]Labelled, error)
}

type kubeSource struct{ k *labkit.Kube }

func (s kubeSource) Labelled(ctx context.Context) ([]Labelled, error) {
	sel := metav1.ListOptions{LabelSelector: labkit.LabelInstalledBy + "=" + labkit.InstalledByValue}
	var out []Labelled
	add := func(kind string, items []metav1.Object) {
		for _, o := range items {
			out = append(out, Labelled{kind, o.GetNamespace(), o.GetName(), o.GetLabels()})
		}
	}
	apps := s.k.Core.AppsV1()
	d, err := apps.Deployments("").List(ctx, sel)
	if err != nil {
		return nil, err
	}
	ds, err := apps.DaemonSets("").List(ctx, sel)
	if err != nil {
		return nil, err
	}
	ss, err := apps.StatefulSets("").List(ctx, sel)
	if err != nil {
		return nil, err
	}
	var objs []metav1.Object
	for i := range d.Items {
		objs = append(objs, &d.Items[i])
	}
	add("Deployment", objs)
	objs = nil
	for i := range ds.Items {
		objs = append(objs, &ds.Items[i])
	}
	add("DaemonSet", objs)
	objs = nil
	for i := range ss.Items {
		objs = append(objs, &ss.Items[i])
	}
	add("StatefulSet", objs)
	appl, err := s.k.Dynamic.Resource(labkit.ApplicationGVR).Namespace("").List(ctx, sel)
	if err != nil {
		return nil, err
	}
	for _, a := range appl.Items {
		out = append(out, Labelled{"Application", a.GetNamespace(), a.GetName(), a.GetLabels()})
	}
	return out, nil
}

var newSource = func(env *checks.Env) (Source, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	return kubeSource{k}, nil
}

// sweeper is the foundation component whose image is in the lock only once
// it is released; the infrastructure layer installs it from then on.
const sweeper = "officina-sweeper"

// Options are what the lab's lock decides about the allowed set.
type Options struct {
	// SweeperLocked is set when the lock has the sweeper's image.
	SweeperLocked bool
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	l, err := labkit.LoadLock(env.RepoRoot)
	if err != nil {
		return checks.Report{}, err
	}
	o := Options{SweeperLocked: SweeperLocked(l)}
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return EvaluateWith(ctx, src, o)
}

// SweeperLocked reports whether the lock has the sweeper's image, the
// condition under which the lab installs the sweeper.
func SweeperLocked(l *labkit.Lock) bool {
	for _, c := range l.Components {
		if c.Name == sweeper {
			return true
		}
	}
	return false
}

// Evaluate compares the labelled components with the allowed set of a lab
// whose lock has the sweeper's image.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	return EvaluateWith(ctx, src, Options{SweeperLocked: true})
}

// EvaluateWith compares the labelled components with the allowed set; the
// sweeper is required only while the lock has its image.
func EvaluateWith(ctx context.Context, src Source, o Options) (checks.Report, error) {
	objs, err := src.Labelled(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	var p labkit.Problems
	found := map[Component]bool{}
	for _, o := range objs {
		c := Component{o.Labels[labkit.LabelComponent], o.Labels[labkit.LabelStage]}
		if c.Name == "" || c.Stage == "" {
			p.Addf("%s %s/%s carries the inventory label without a component and stage", o.Kind, o.Namespace, o.Name)
			continue
		}
		found[c] = true
	}
	allowed := map[Component]bool{}
	for _, c := range Allowed {
		allowed[c] = true
		if !found[c] && (c.Name != sweeper || o.SweeperLocked) {
			p.Addf("component %s (%s) is not installed by the infrastructure layer", c.Name, c.Stage)
		}
	}
	components := []Component{}
	for c := range found {
		components = append(components, c)
		if !allowed[c] {
			p = append(p, fmt.Sprintf("component %s (%s) is installed by the infrastructure layer but is not a foundation component", c.Name, c.Stage))
		}
	}
	sort.Slice(components, func(i, j int) bool {
		if components[i].Stage != components[j].Stage {
			return components[i].Stage < components[j].Stage
		}
		return components[i].Name < components[j].Name
	})
	sort.Strings(p)
	return p.Report(map[string]any{"components": components}), nil
}

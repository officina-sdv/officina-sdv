// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package noderemove is the conformance scenario conf.node-remove: the
// fourth server removed from the configuration is planned as a drain
// followed by its removal, and apply drains it and removes it from the
// cluster; a configuration with fewer than three servers is refused and
// nothing changes.
package noderemove

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.node-remove"

// Check is the registration of conf.node-remove.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// MinServers is the smallest lab.
const MinServers = 3

// Source drives a lab that runs its spare server as a fourth node.
type Source interface {
	Spare() (string, error)
	// Plan and Apply read a configuration with the first keep servers.
	Plan(ctx context.Context, keep int) (labkit.DeployerResult, error)
	Apply(ctx context.Context, keep int) (labkit.DeployerResult, error)
	NodeExists(ctx context.Context, name string) (bool, error)
	Nodes(ctx context.Context) (int, error)
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

// Changes returns the resources and actions of plan --output json, in order.
func Changes(out []byte) ([]string, error) {
	var doc struct {
		Infrastructure struct {
			Changes []struct {
				Resource string `json:"resource"`
				Action   string `json:"action"`
			} `json:"changes"`
		} `json:"infrastructure"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("plan output: %w", err)
	}
	var out2 []string
	for _, c := range doc.Infrastructure.Changes {
		out2 = append(out2, c.Action+" "+c.Resource)
	}
	return out2, nil
}

// Evaluate runs the scenario and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	d := map[string]any{}
	spare, err := src.Spare()
	if err != nil {
		return checks.Report{}, err
	}
	res, err := src.Plan(ctx, MinServers)
	if err != nil {
		return checks.Report{}, err
	}
	changes, err := Changes(res.Stdout)
	if err != nil {
		return checks.Report{}, err
	}
	d["removalPlan"] = changes
	drain := slices.Index(changes, "update node/"+spare+"/drain")
	remove := slices.Index(changes, "delete node/"+spare)
	if drain < 0 || remove < 0 || drain > remove {
		p.Addf("plan of the removal lists %v; want the drain of %s before its removal", changes, spare)
	}
	res, err = src.Apply(ctx, MinServers)
	if err != nil {
		return checks.Report{}, err
	}
	if res.ExitCode != confkit.ExitOK {
		p.Addf("apply removing %s exited %d", spare, res.ExitCode)
	}
	exists, err := src.NodeExists(ctx, spare)
	if err != nil {
		return checks.Report{}, err
	}
	if exists {
		p.Addf("%s is still a node of the cluster after apply", spare)
	}

	before, err := src.Nodes(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	for _, act := range []func(context.Context, int) (labkit.DeployerResult, error){src.Plan, src.Apply} {
		res, err := act(ctx, MinServers-1)
		if err != nil {
			return checks.Report{}, err
		}
		if res.ExitCode != confkit.ExitConfig {
			p.Addf("a configuration with %d servers was not refused (exit %d)", MinServers-1, res.ExitCode)
		}
	}
	after, err := src.Nodes(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if after != before {
		p.Addf("the refused configuration changed the number of nodes from %d to %d", before, after)
	}
	return p.Report(d), nil
}

// LabSource drives a lab through its deployer.
type LabSource struct {
	Lab *confkit.Lab
}

// Spare implements Source.
func (s *LabSource) Spare() (string, error) {
	sp, err := s.Lab.Spare()
	return sp.Name, err
}

func (s *LabSource) run(ctx context.Context, keep int, args ...string) (labkit.DeployerResult, error) {
	l, done, err := s.Lab.WithServers(keep, "")
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	defer done()
	return l.Run(ctx, nil, args...)
}

// Plan implements Source.
func (s *LabSource) Plan(ctx context.Context, keep int) (labkit.DeployerResult, error) {
	return s.run(ctx, keep, "plan", "--output", "json")
}

// Apply implements Source.
func (s *LabSource) Apply(ctx context.Context, keep int) (labkit.DeployerResult, error) {
	return s.run(ctx, keep, "apply")
}

// NodeExists implements Source.
func (s *LabSource) NodeExists(ctx context.Context, name string) (bool, error) {
	n, err := s.Lab.NodePool(ctx, name)
	return n.Exists, err
}

// Nodes implements Source.
func (s *LabSource) Nodes(ctx context.Context) (int, error) {
	k, err := s.Lab.Kube()
	if err != nil {
		return 0, err
	}
	nodes, err := k.Core.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, err
	}
	return len(nodes.Items), nil
}

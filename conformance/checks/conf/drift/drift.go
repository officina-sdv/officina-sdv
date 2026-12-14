// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package drift is the conformance scenario conf.drift: a Helm value
// changed by hand, a deleted NetworkPolicy and an edited node label are
// listed by plan as drift and restored by apply; a GitOps-owned object
// changed by hand is restored by GitOps self-heal.
package drift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.drift"

// Check is the registration of conf.drift.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// FormApply is the documented apply that restores the drift.
const FormApply = "officina-bootloader apply"

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormApply}

// SelfHealTimeout bounds the wait for GitOps self-heal.
const SelfHealTimeout = 10 * time.Minute

// Kind is what was changed by hand.
type Kind string

// The hand-made changes of the scenario.
const (
	HelmValue           Kind = "helm-value"
	DeployerPolicy      Kind = "deployer-network-policy"
	NodeLabel           Kind = "node-label"
	GitOpsNetworkPolicy Kind = "gitops-network-policy"
)

// Kinds are the hand-made changes in the order the scenario makes them.
var Kinds = []Kind{HelmValue, DeployerPolicy, NodeLabel, GitOpsNetworkPolicy}

// Change is one hand-made change.
type Change struct {
	Kind Kind
	// Object names the changed object, for the report.
	Object string
	// Match is a text that the drift entry's resource contains.
	Match string
	// Namespace and Name identify the changed object in the cluster.
	Namespace, Name string
}

// Source drives the lab.
type Source interface {
	// Make changes the lab by hand.
	Make(ctx context.Context, k Kind) (Change, error)
	Plan(ctx context.Context) (labkit.DeployerResult, error)
	// Restored reports whether the change is undone.
	Restored(ctx context.Context, c Change) (bool, error)
	// RunDocumented runs the documented apply.
	confkit.Documented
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
	return Evaluate(ctx, src, SelfHealTimeout, 15*time.Second)
}

// Entry is one drift entry of the plan.
type Entry struct {
	Layer       string `json:"layer"`
	Stage       string `json:"stage,omitempty"`
	Application string `json:"application,omitempty"`
	Resource    string `json:"resource"`
}

func (e Entry) String() string {
	return strings.TrimSpace(e.Layer + " " + e.Stage + e.Application + " " + e.Resource)
}

// ParseDrift reads the drift entries of plan --output json.
func ParseDrift(out []byte) ([]Entry, error) {
	var doc struct {
		Drift []Entry `json:"drift"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("plan output: %w", err)
	}
	return doc.Drift, nil
}

func listed(c Change, drift []Entry) bool {
	for _, e := range drift {
		if strings.Contains(e.Resource, c.Match) || strings.Contains(e.Stage+"/"+e.Resource, c.Match) {
			return true
		}
	}
	return false
}

// Evaluate runs the scenario and applies the pass rules.
func Evaluate(ctx context.Context, src Source, selfHeal, interval time.Duration) (checks.Report, error) {
	var p labkit.Problems
	d := map[string]any{}
	docs := &confkit.Docs{}
	err := evaluate(ctx, src, &p, d, docs, selfHeal, interval)
	if errors.Is(err, ErrUnavailable) {
		p.Addf("%v", err)
		err = nil
	}
	if err != nil {
		return checks.Report{}, err
	}
	docs.Into(d)
	return p.Report(d), nil
}

func evaluate(ctx context.Context, src Source, p *labkit.Problems, d map[string]any, docs *confkit.Docs, selfHeal, interval time.Duration) error {
	var made []Change
	for _, k := range Kinds {
		c, err := src.Make(ctx, k)
		if err != nil {
			return err
		}
		made = append(made, c)
	}
	res, err := src.Plan(ctx)
	if err != nil {
		return err
	}
	drift, err := ParseDrift(res.Stdout)
	if err != nil {
		return err
	}
	entries := make([]string, 0, len(drift))
	for _, e := range drift {
		entries = append(entries, e.String())
	}
	d["drift"] = entries
	for _, c := range made {
		if c.Kind == GitOpsNetworkPolicy {
			continue // self-heal may have restored it before the plan
		}
		if !listed(c, drift) {
			p.Addf("plan does not list %s (%s) as drift", c.Object, c.Kind)
		}
	}
	res, ok, err := docs.Run(ctx, src, FormApply, confkit.DocsInput{User: confkit.UserAdmin})
	if err != nil {
		return err
	}
	d["applyExit"] = res.ExitCode
	if !ok {
		p.Addf("apply exited %d", res.ExitCode)
	}
	for _, c := range made {
		if c.Kind == GitOpsNetworkPolicy {
			continue
		}
		ok, err := src.Restored(ctx, c)
		if err != nil {
			return err
		}
		if !ok {
			p.Addf("apply did not restore %s (%s)", c.Object, c.Kind)
		}
	}
	for _, c := range made {
		if c.Kind != GitOpsNetworkPolicy {
			continue
		}
		ok, err := waitRestored(ctx, src, c, selfHeal, interval)
		if err != nil {
			return err
		}
		d["selfHealed"] = ok
		if !ok {
			p.Addf("GitOps self-heal did not restore %s within %s", c.Object, selfHeal)
		}
	}
	return nil
}

func waitRestored(ctx context.Context, src Source, c Change, timeout, interval time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		ok, err := src.Restored(ctx, c)
		if err != nil || ok {
			return ok, err
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(interval):
		}
	}
}

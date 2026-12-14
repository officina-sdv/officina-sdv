// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package pools is the conformance scenario conf.pools: a fourth server
// added to pool rt-hil joins with the pool's label and taint in under an
// hour; a pod pinned to it without the toleration stays Pending with an
// untolerated-taint event while one with the toleration runs there; moving
// the server to pool sim relabels and retaints it; an unknown pool is
// refused with the valid names.
package pools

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
const Name = "conf.pools"

// Check is the registration of conf.pools.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// The pool scheme.
const (
	PoolLabel = "officina-sdv.github.io/pool"
	AddPool   = "rt-hil"
	MovePool  = "sim"
	// AddLimit is the longest an added server may take to join.
	AddLimit = time.Hour
)

// The documented plan and apply of the node pool page, run with the spare
// server listed in its pool.
const (
	FormPlan  = "officina-bootloader plan"
	FormApply = "officina-bootloader apply"
)

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormPlan, FormApply}

// ValidPools are the pool names an unknown pool's refusal lists.
var ValidPools = []string{"platform", "storage", "build", "rbe", "vecu", "sim", "rt-hil", "ai"}

// Node is a node's pool label and taints as the cluster has them.
type Node struct {
	Exists bool
	Label  string
	Taints []string // key=value:effect
}

// Pod is where a test pod ended up.
type Pod struct {
	Phase string
	Node  string
	// UntoleratedTaint reports a scheduling event naming an untolerated taint.
	UntoleratedTaint bool
}

// Source drives the lab. Pool is the spare server's pool in the
// configuration the deployer reads ("" leaves it out).
type Source interface {
	// Spare is the name of the fourth server.
	Spare() (string, error)
	Plan(ctx context.Context, pool string) (labkit.DeployerResult, error)
	Apply(ctx context.Context, pool string) (labkit.DeployerResult, error)
	Node(ctx context.Context, name string) (Node, error)
	// RunPod starts a test pod pinned by nodeSelector to a pool, with or
	// without the pool's toleration, and reports where it ended up.
	RunPod(ctx context.Context, pool string, tolerate bool) (Pod, error)
	Now() time.Time
	// PoolInput is the input of documented commands that read a
	// configuration listing the spare server in the pool; done removes it.
	PoolInput(pool string) (in confkit.DocsInput, done func(), err error)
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
	return Evaluate(ctx, src)
}

// Evaluate runs the scenario and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	d := map[string]any{}
	docs := &confkit.Docs{}
	err := evaluate(ctx, src, &p, d, docs)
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

func taint(pool string) string { return PoolLabel + "=" + pool + ":NoSchedule" }

// PlanChanges returns the infrastructure changes of plan --output json.
func PlanChanges(out []byte) ([]map[string]string, error) {
	var doc struct {
		Infrastructure struct {
			Changes []map[string]string `json:"changes"`
		} `json:"infrastructure"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("plan output: %w", err)
	}
	return doc.Infrastructure.Changes, nil
}

func evaluate(ctx context.Context, src Source, p *labkit.Problems, d map[string]any, docs *confkit.Docs) error {
	spare, err := src.Spare()
	if err != nil {
		return err
	}
	// The spare is added as the node pool page documents: lab.yaml lists it
	// in the pool, then plan and apply.
	in, done, err := src.PoolInput(AddPool)
	if err != nil {
		return err
	}
	defer done()
	res, ok, err := docs.Run(ctx, src, FormPlan, in)
	if err != nil {
		return err
	}
	if !ok {
		p.Addf("plan with %s in %s exited %d", spare, AddPool, res.ExitCode)
	}
	start := src.Now()
	res, ok, err = docs.Run(ctx, src, FormApply, in)
	if err != nil {
		return err
	}
	took := src.Now().Sub(start)
	d["addNodeSeconds"] = int(took.Seconds())
	if !ok {
		p.Addf("apply adding %s to %s exited %d", spare, AddPool, res.ExitCode)
	}
	if took > AddLimit {
		p.Addf("adding %s took %s, more than %s", spare, took.Round(time.Minute), AddLimit)
	}
	n, err := src.Node(ctx, spare)
	if err != nil {
		return err
	}
	if !n.Exists || n.Label != AddPool || len(n.Taints) != 1 || n.Taints[0] != taint(AddPool) {
		p.Addf("%s joined with label %q and taints %v, want %s=%s and %s", spare, n.Label, n.Taints, PoolLabel, AddPool, taint(AddPool))
	}

	without, err := src.RunPod(ctx, AddPool, false)
	if err != nil {
		return err
	}
	if without.Phase != "Pending" || !without.UntoleratedTaint {
		p.Addf("a pod without the toleration is %s on %q (untolerated-taint event: %v), want Pending with the event", without.Phase, without.Node, without.UntoleratedTaint)
	}
	with, err := src.RunPod(ctx, AddPool, true)
	if err != nil {
		return err
	}
	if with.Phase != "Running" || with.Node != spare {
		p.Addf("a pod with the toleration is %s on %q, want Running on %s", with.Phase, with.Node, spare)
	}

	res, err = src.Plan(ctx, MovePool)
	if err != nil {
		return err
	}
	changes, err := PlanChanges(res.Stdout)
	if err != nil {
		return err
	}
	var onNode []string
	for _, c := range changes {
		if strings.HasPrefix(c["resource"], "node/"+spare+"/") {
			onNode = append(onNode, c["resource"])
		}
	}
	d["moveChanges"] = onNode
	if len(onNode) != 2 {
		p.Addf("plan of the move to %s lists %v on %s, want its label and its taint", MovePool, onNode, spare)
	}
	res, err = src.Apply(ctx, MovePool)
	if err != nil {
		return err
	}
	if res.ExitCode != confkit.ExitOK {
		p.Addf("apply moving %s to %s exited %d", spare, MovePool, res.ExitCode)
	}
	if n, err = src.Node(ctx, spare); err != nil {
		return err
	}
	if n.Label != MovePool || len(n.Taints) != 1 || n.Taints[0] != taint(MovePool) {
		p.Addf("after the move %s has label %q and taints %v", spare, n.Label, n.Taints)
	}

	res, err = src.Plan(ctx, "gpu")
	if err != nil {
		return err
	}
	out := string(res.Stdout) + string(res.Stderr)
	listed := true
	for _, v := range ValidPools {
		listed = listed && strings.Contains(out, v)
	}
	if res.ExitCode != confkit.ExitConfig || !listed {
		p.Addf("plan with the unknown pool gpu exited %d without listing the valid pools", res.ExitCode)
	}
	return nil
}

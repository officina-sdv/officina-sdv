// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package versions is the smoke check smoke.versions: the component manifest
// of the lab has no deviation and is built in under five minutes.
package versions

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/signatures"
)

// Name is the public name of the check.
const Name = "smoke.versions"

// MaxDuration is the longest time building the manifest may take.
const MaxDuration = 5 * time.Minute

// Check is the registration of smoke.versions.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// Deviation is one deviation of the component manifest.
type Deviation struct {
	Reason    string `json:"reason"`
	Image     string `json:"image,omitempty"`
	Component string `json:"component,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
}

// where returns "namespace/pod" (or the pod alone without a namespace).
func (d Deviation) where() string {
	if d.Namespace == "" {
		return d.Pod
	}
	return d.Namespace + "/" + d.Pod
}

// Manifest is the part of the component manifest the check reads.
type Manifest struct {
	Components []json.RawMessage `json:"components"`
	Running    []json.RawMessage `json:"running"`
	Deviations []Deviation       `json:"deviations"`
}

// Builder builds the component manifest of the lab.
type Builder interface {
	Build(ctx context.Context) (Manifest, error)
}

// BuilderFunc adapts a function to a Builder.
type BuilderFunc func(ctx context.Context) (Manifest, error)

// Build calls f.
func (f BuilderFunc) Build(ctx context.Context) (Manifest, error) { return f(ctx) }

// NewBuilder returns the manifest builder of a run. The deployer replaces it
// with its inventory, run in-process; the conformance runner runs the
// deployer's versions command.
var NewBuilder = func(env *checks.Env) (Builder, error) {
	d, err := labkit.NewDeployer(env)
	if err != nil {
		return nil, err
	}
	return DeployerBuilder{Deployer: d, Args: labkit.OperatorArgs(env)}, nil
}

// DeployerBuilder runs "versions --output json" through the deployer.
type DeployerBuilder struct {
	Deployer labkit.Deployer
	Args     []string
}

// Build runs the versions command and parses its manifest.
func (b DeployerBuilder) Build(ctx context.Context) (Manifest, error) {
	args := append([]string{"versions"}, b.Args...)
	res, err := b.Deployer.Run(ctx, append(args, "--output", "json"), nil)
	if err != nil {
		return Manifest{}, err
	}
	if res.ExitCode != 0 {
		return Manifest{}, fmt.Errorf("versions exited %d", res.ExitCode)
	}
	var m Manifest
	if err := json.Unmarshal(res.Stdout, &m); err != nil {
		return Manifest{}, fmt.Errorf("versions output: %w", err)
	}
	return m, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	b, err := NewBuilder(env)
	if err != nil {
		return checks.Report{}, err
	}
	// The deployer's smoke suite leaves the target to the checks: it is read
	// from the lab's record, as the other checks do.
	lab := env.Lab
	if lab.Target == "" {
		k, err := labkit.NewKube(env)
		if err != nil {
			return checks.Report{}, err
		}
		if lab, err = labkit.LabOf(ctx, env, k); err != nil {
			return checks.Report{}, err
		}
	}
	return EvaluateLab(ctx, b, time.Now, lab)
}

// PartStaticControlPlane is the part that does not apply on an existing
// cluster: the static control-plane pods run images of the locked kind node
// image, which the lock lists as that image, not image by image.
const PartStaticControlPlane = "static-control-plane"

// Evaluate builds the manifest of a lab on servers.
func Evaluate(ctx context.Context, b Builder, now func() time.Time) (checks.Report, error) {
	return EvaluateLab(ctx, b, now, checks.Lab{})
}

// EvaluateLab builds the manifest, timing it, and passes when it has no
// deviation that applies to the lab and took less than MaxDuration.
func EvaluateLab(ctx context.Context, b Builder, now func() time.Time, lab checks.Lab) (checks.Report, error) {
	start := now()
	m, err := b.Build(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	d := now().Sub(start)
	var p labkit.Problems
	if lab.ExistingCluster() {
		m.Deviations = slices.DeleteFunc(slices.Clone(m.Deviations), func(dev Deviation) bool {
			ns, name, _ := strings.Cut(dev.where(), "/")
			return signatures.IsStaticControlPlane(ns, name)
		})
	}
	for _, dev := range m.Deviations {
		in := ""
		if w := dev.where(); w != "" {
			in = " in pod " + w
		}
		p.Addf("deviation %s: %s%s%s", dev.Reason, dev.Component, dev.Image, in)
	}
	if d >= MaxDuration {
		p.Addf("building the manifest took %s, want less than %s", d.Round(time.Second), MaxDuration)
	}
	if len(m.Components) == 0 {
		p.Addf("the manifest lists no component")
	}
	devs := m.Deviations
	if devs == nil {
		devs = []Deviation{}
	}
	details := map[string]any{
		"deviations":      devs,
		"counts":          map[string]int{"components": len(m.Components), "running": len(m.Running), "deviations": len(m.Deviations)},
		"durationSeconds": int(d.Seconds()),
	}
	if lab.ExistingCluster() {
		details["notApplicable"] = []checks.NotApplicablePart{{Part: PartStaticControlPlane, Reason: checks.ReasonExistingCluster}}
	}
	return p.Report(details), nil
}

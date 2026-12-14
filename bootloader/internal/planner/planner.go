// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
)

// Stages of each infrastructure layer.
var (
	AnsibleStages = []string{"stage1"}
	TofuStages    = []string{"stage2", "stage3"}
)

// RootApplication is the GitOps root application.
const RootApplication = "officina-sdv"

// Change actions.
const (
	ActionCreate  = "create"
	ActionUpdate  = "update"
	ActionDelete  = "delete"
	ActionReplace = "replace"
)

// Drift layers.
const (
	LayerInfrastructure = "infrastructure"
	LayerGitOps         = "gitops"
)

// Operator is the person the plan is attributed to.
type Operator = identity.Operator

// Header identifies the run and its inputs.
type Header struct {
	RunID          string
	LabName        string
	GitRevision    string
	DeployerDigest string
	ConfigHash     string
	Operator       Operator
}

// CheckResult is one preflight result.
type CheckResult struct {
	Name    string         `json:"name"`
	Verdict string         `json:"verdict"`
	Details map[string]any `json:"details,omitempty"`
}

// Warning does not change the exit status.
type Warning struct {
	Name    string `json:"name"`
	Message string `json:"message"`
}

// Blocker stops apply; plan exits 3.
type Blocker struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// Environment is what the preflight found.
type Environment struct {
	Preflight     []CheckResult
	Warnings      []Warning
	ApplyBlockers []Blocker
}

// InfraChange is one change of the infrastructure layer.
type InfraChange struct {
	Stage    string `json:"stage"`
	Resource string `json:"resource"`
	Action   string `json:"action"`
	Reason   string `json:"reason"`
}

// GitOpsChange is one change of the GitOps layer.
type GitOpsChange struct {
	Application string `json:"application"`
	Resource    string `json:"resource"`
	Action      string `json:"action"`
	Reason      string `json:"reason"`
}

// Drift is a difference made outside the deployer and GitOps.
type Drift struct {
	Layer       string `json:"layer"`
	Stage       string `json:"stage,omitempty"`
	Application string `json:"application,omitempty"`
	Resource    string `json:"resource"`
}

// Infrastructure lists the infrastructure changes.
type Infrastructure struct {
	Changes []InfraChange `json:"changes"`
}

// GitOps lists the GitOps changes.
type GitOps struct {
	Changes []GitOpsChange `json:"changes"`
}

// Plan is the output of plan (the Plan entity).
type Plan struct {
	RunID          string         `json:"runId"`
	LabName        string         `json:"labName"`
	GitRevision    string         `json:"gitRevision"`
	DeployerDigest string         `json:"deployerDigest"`
	ConfigHash     string         `json:"configHash"`
	Operator       Operator       `json:"operator"`
	Preflight      []CheckResult  `json:"preflight"`
	Infrastructure Infrastructure `json:"infrastructure"`
	GitOps         GitOps         `json:"gitops"`
	Drift          []Drift        `json:"drift"`
	ChangeCount    int            `json:"changeCount"`
	ApplyBlockers  []Blocker      `json:"applyBlockers"`
	Warnings       []Warning      `json:"warnings"`
}

// Sources are the raw differences that plan collects.
type Sources struct {
	// Ansible holds the check-mode output (ansible.posix.json callback) per stage.
	Ansible map[string][]byte
	// Tofu holds `tofu show -json` of each stage's plan.
	Tofu map[string][]byte
	// Addons is the unified diff of the rendered add-on manifests.
	Addons []byte
	// RootApplications are the Applications rendered from the root chart, for
	// a lab without a cluster.
	RootApplications []byte
	// Applications are the GitOps engine's Applications of an installed lab.
	Applications []byte
	// ValueChanges lists, per Application, the configuration fields whose
	// change reaches its values.
	ValueChanges map[string][]string
	// Stage1 are stage 1's changes on an existing cluster, listed by the
	// stage itself instead of Ansible check mode and the add-on diff.
	Stage1 []InfraChange
}

// Build merges the sources into one plan.
func Build(h Header, env Environment, src *Sources) (*Plan, error) {
	if src == nil {
		return nil, errors.New("planner: no sources")
	}
	p := &Plan{
		RunID:          h.RunID,
		LabName:        h.LabName,
		GitRevision:    h.GitRevision,
		DeployerDigest: h.DeployerDigest,
		ConfigHash:     h.ConfigHash,
		Operator:       h.Operator,
		Preflight:      nonNil(env.Preflight),
		Infrastructure: Infrastructure{Changes: []InfraChange{}},
		GitOps:         GitOps{Changes: []GitOpsChange{}},
		Drift:          []Drift{},
		ApplyBlockers:  nonNil(env.ApplyBlockers),
		Warnings:       nonNil(env.Warnings),
	}
	p.Infrastructure.Changes = append(p.Infrastructure.Changes, src.Stage1...)
	for _, stage := range sortedStages(src.Ansible) {
		changes, err := ansibleChanges(stage, src.Ansible[stage])
		if err != nil {
			return nil, err
		}
		p.Infrastructure.Changes = append(p.Infrastructure.Changes, changes...)
	}
	addons, err := addonChanges(src.Addons)
	if err != nil {
		return nil, err
	}
	p.Infrastructure.Changes = append(p.Infrastructure.Changes, addons...)
	for _, stage := range sortedStages(src.Tofu) {
		changes, drift, err := tofuChanges(stage, src.Tofu[stage])
		if err != nil {
			return nil, err
		}
		p.Infrastructure.Changes = append(p.Infrastructure.Changes, changes...)
		p.Drift = append(p.Drift, drift...)
	}
	var gitops []GitOpsChange
	var drift []Drift
	if src.Applications != nil {
		gitops, drift, err = applicationChanges(src.Applications, h.GitRevision, src.ValueChanges)
	} else {
		gitops, err = rootApplicationChanges(src.RootApplications)
	}
	if err != nil {
		return nil, err
	}
	p.GitOps.Changes = append(p.GitOps.Changes, gitops...)
	p.Drift = append(p.Drift, drift...)
	p.ChangeCount = len(p.Infrastructure.Changes) + len(p.GitOps.Changes)
	return p, nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func sortedStages(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Runners produce the sources on a real lab.
type Runners struct {
	Ansible AnsibleRunner
	Tofu    TofuRunner
	Addons  AddonDiffer
	GitOps  GitOpsDiffer
	// Stage1, when set, lists stage 1's changes on an existing cluster;
	// Ansible and Addons are then not used.
	Stage1 Stage1Differ
	// PlanDir receives the OpenTofu plan files (on the state volume).
	PlanDir string
	// ClusterExists selects the GitOps source: the live Applications, or the
	// Applications rendered from the root chart.
	ClusterExists bool
	// Revision is the Git revision GitOps is compared against.
	Revision string
}

// AnsibleRunner runs the stage's playbook in check mode.
type AnsibleRunner interface {
	Check(ctx context.Context, stage string) ([]byte, error)
}

// Stage1Differ lists stage 1's changes on an existing cluster: the add-ons
// and the files it would write, without changing anything.
type Stage1Differ interface {
	Changes(ctx context.Context) ([]InfraChange, error)
}

// TofuRunner plans a stage into planFile and returns `tofu show -json`.
type TofuRunner interface {
	Plan(ctx context.Context, stage, planFile string) ([]byte, error)
}

// AddonDiffer returns the diff of the rendered add-on manifests.
type AddonDiffer interface {
	Diff(ctx context.Context) ([]byte, error)
}

// GitOpsDiffer returns the live Applications or the rendered root Applications.
type GitOpsDiffer interface {
	Diff(ctx context.Context, revision string) ([]byte, error)
	RootApplications(ctx context.Context, revision string) ([]byte, error)
}

// Collect runs every runner, in the order of the plan: infrastructure diff
// (Ansible check mode, add-ons, OpenTofu per stage), then the GitOps diff.
func Collect(ctx context.Context, r Runners) (*Sources, error) {
	src := &Sources{Ansible: map[string][]byte{}, Tofu: map[string][]byte{}}
	if r.Stage1 != nil {
		changes, err := r.Stage1.Changes(ctx)
		if err != nil {
			return nil, fmt.Errorf("stage 1 on the existing cluster: %w", err)
		}
		src.Stage1 = changes
	} else {
		for _, stage := range AnsibleStages {
			out, err := r.Ansible.Check(ctx, stage)
			if err != nil {
				return nil, fmt.Errorf("ansible check mode of %s: %w", stage, err)
			}
			src.Ansible[stage] = out
		}
		out, err := r.Addons.Diff(ctx)
		if err != nil {
			return nil, fmt.Errorf("add-on diff: %w", err)
		}
		src.Addons = out
	}
	var err error
	for _, stage := range TofuStages {
		planFile := filepath.Join(r.PlanDir, "tofu-"+stage+".plan")
		out, err := r.Tofu.Plan(ctx, stage, planFile)
		if err != nil {
			return nil, fmt.Errorf("opentofu plan of %s: %w", stage, err)
		}
		src.Tofu[stage] = out
	}
	if r.ClusterExists {
		if src.Applications, err = r.GitOps.Diff(ctx, r.Revision); err != nil {
			return nil, fmt.Errorf("gitops diff: %w", err)
		}
		if src.Applications == nil {
			src.Applications = []byte{}
		}
	} else if src.RootApplications, err = r.GitOps.RootApplications(ctx, r.Revision); err != nil {
		return nil, fmt.Errorf("root applications: %w", err)
	}
	return src, nil
}

// LoadSamples reads sources from a directory laid out like
// conformance/testdata/plan/<scenario>.
func LoadSamples(dir string) (*Sources, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	src := &Sources{Ansible: map[string][]byte{}, Tofu: map[string][]byte{}}
	read := func(name string) ([]byte, error) {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // test sample directory
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return b, err
	}
	for _, stage := range AnsibleStages {
		b, err := read("ansible-" + stage + ".json")
		if err != nil {
			return nil, err
		}
		if b != nil {
			src.Ansible[stage] = b
		}
	}
	for _, stage := range TofuStages {
		b, err := read("tofu-" + stage + ".json")
		if err != nil {
			return nil, err
		}
		if b != nil {
			if _, _, err := tofuChanges(stage, b); err != nil {
				return nil, err
			}
			src.Tofu[stage] = b
		}
	}
	var err error
	if src.Addons, err = read("addons.diff"); err != nil {
		return nil, err
	}
	if src.RootApplications, err = read("root-applications.yaml"); err != nil {
		return nil, err
	}
	if src.Applications, err = read("applications.json"); err != nil {
		return nil, err
	}
	vc, err := read("value-changes.yaml")
	if err != nil {
		return nil, err
	}
	if vc != nil {
		if src.ValueChanges, err = parseValueChanges(vc); err != nil {
			return nil, err
		}
	}
	return src, nil
}

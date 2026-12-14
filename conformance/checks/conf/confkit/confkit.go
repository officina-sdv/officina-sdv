// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package confkit holds what the conformance scenarios share: the test lab
// with its driver and deployer, the deployer's plan and smoke output, and
// snapshots of the servers and the cluster.
package confkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// Deployer exit statuses of the command-line contract.
const (
	ExitOK         = 0
	ExitError      = 1
	ExitConfig     = 2
	ExitPreflight  = 3
	ExitSmoke      = 5
	ExitEvidence   = 6
	ExitLocked     = 7
	ExitArtefact   = 8
	ExitNotAllowed = 9
)

// Commands runs deployer commands.
type Commands interface {
	Run(ctx context.Context, stdin io.Reader, args ...string) (labkit.DeployerResult, error)
}

// Lab is a test lab driven by a scenario.
type Lab struct {
	Env      *checks.Env
	File     *driver.LabFile
	Driver   driver.Driver
	Remote   driver.Runner
	Deployer *labkit.ContainerDeployer
	Operator []string
	// Approve completes the device sign-ins of documented commands as a
	// scenario user; nil while the lab has no sign-in helper.
	Approve DeviceApprover
	// BrowserSignIn completes the authorization-code sign-ins of documented
	// commands (the Argo CD CLI) as a scenario user; nil while the lab has
	// no sign-in helper.
	BrowserSignIn BrowserApprover
}

// New connects to the lab of a run: its driver over SSH and its deployer.
func New(env *checks.Env) (*Lab, error) {
	ld, err := labkit.NewLabDriver(env)
	if err != nil {
		return nil, err
	}
	d, err := labkit.NewDeployer(env)
	if err != nil {
		return nil, err
	}
	cd, ok := d.(*labkit.ContainerDeployer)
	if !ok {
		return nil, errors.New("the scenarios need the container deployer")
	}
	return &Lab{Env: env, File: ld.File, Driver: ld.Driver, Remote: ld.Remote, Deployer: cd, Operator: labkit.OperatorArgs(env)}, nil
}

// Run runs a deployer command with the operator's identity arguments.
func (l *Lab) Run(ctx context.Context, stdin io.Reader, args ...string) (labkit.DeployerResult, error) {
	return l.Deployer.Run(ctx, append(append([]string{}, args...), l.Operator...), stdin)
}

// WithConfigDir returns the lab with the deployer reading another
// configuration directory (for broken or variant configurations).
func (l *Lab) WithConfigDir(dir string) *Lab {
	c := *l
	d := *l.Deployer
	d.ConfigDir = dir
	c.Deployer = &d
	return &c
}

// WithEnv returns the lab with extra environment for the deployer
// container.
func (l *Lab) WithEnv(kv ...string) *Lab {
	c := *l
	d := *l.Deployer
	d.Env = append(append([]string{}, d.Env...), kv...)
	c.Deployer = &d
	return &c
}

// RunStream runs a deployer command with the operator's identity arguments
// and calls onLine for each output line as it arrives.
func (l *Lab) RunStream(ctx context.Context, onLine func(string), args ...string) (labkit.DeployerResult, error) {
	return l.Deployer.RunStream(ctx, append(append([]string{}, args...), l.Operator...), nil, onLine)
}

// Servers returns the names of the lab's servers that are not spares.
func (l *Lab) Servers() []string {
	var out []string
	for _, s := range labkit.ActiveServers(l.File) {
		out = append(out, s.Name)
	}
	return out
}

// StateDir is the deployer's state directory on this host.
func (l *Lab) StateDir() string { return l.Deployer.StateDir }

// ConfigDir is the deployer's configuration directory on this host.
func (l *Lab) ConfigDir() string { return l.Deployer.ConfigDir }

// Kube returns the cluster clients, or an unreachable error.
func (l *Lab) Kube() (*labkit.Kube, error) { return labkit.NewKube(l.Env) }

// Named is a named entry of the plan output (warnings, apply blockers).
type Named struct {
	Name    string `json:"name"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

// PreflightResult is one preflight result of the plan output.
type PreflightResult struct {
	Name    string         `json:"name"`
	Verdict string         `json:"verdict"`
	Details map[string]any `json:"details,omitempty"`
	Message string         `json:"message,omitempty"`
}

// Plan is the part of the plan output the scenarios read.
type Plan struct {
	RunID          string            `json:"runId"`
	Preflight      []PreflightResult `json:"preflight"`
	ChangeCount    int               `json:"changeCount"`
	ApplyBlockers  []Named           `json:"applyBlockers"`
	Warnings       []Named           `json:"warnings"`
	Infrastructure struct {
		Changes []json.RawMessage `json:"changes"`
	} `json:"infrastructure"`
	GitOps struct {
		Changes []json.RawMessage `json:"changes"`
	} `json:"gitops"`
}

// ParsePlan parses "plan --output json".
func ParsePlan(data []byte) (Plan, error) {
	var p Plan
	if err := json.Unmarshal(data, &p); err != nil {
		return Plan{}, fmt.Errorf("plan output: %w", err)
	}
	return p, nil
}

// PreflightNamed returns the named preflight result, or nil.
func (p Plan) PreflightNamed(name string) *PreflightResult {
	for i := range p.Preflight {
		if p.Preflight[i].Name == name {
			return &p.Preflight[i]
		}
	}
	return nil
}

// HasWarning reports whether the plan carries a warning of that name.
func (p Plan) HasWarning(name string) bool {
	for _, w := range p.Warnings {
		if w.Name == name {
			return true
		}
	}
	return false
}

// RunPlan runs "plan --output json" and parses its output when it has one.
func RunPlan(ctx context.Context, c Commands) (labkit.DeployerResult, *Plan, error) {
	res, err := c.Run(ctx, nil, "plan", "--output", "json")
	if err != nil {
		return res, nil, err
	}
	p, perr := ParsePlan(res.Stdout)
	if perr != nil {
		return res, nil, nil
	}
	return res, &p, nil
}

// SmokeVerdict runs the deployer's smoke command and returns its verdict.
func SmokeVerdict(ctx context.Context, c Commands) (string, error) {
	res, err := c.Run(ctx, nil, "smoke", "--output", "json")
	if err != nil {
		return "", err
	}
	var out struct {
		Verdict string `json:"verdict"`
	}
	if json.Unmarshal(res.Stdout, &out) != nil || out.Verdict == "" {
		return "fail", nil
	}
	return out.Verdict, nil
}

// WaitSmoke runs the smoke suite until it passes or the timeout ends.
func WaitSmoke(ctx context.Context, c Commands, timeout, interval time.Duration) (bool, int, error) {
	deadline := time.Now().Add(timeout)
	tries := 0
	for {
		tries++
		v, err := SmokeVerdict(ctx, c)
		var ue *checks.UnreachableError
		if err != nil && !errors.As(err, &ue) {
			return false, tries, err
		}
		if v == "pass" {
			return true, tries, nil
		}
		if time.Now().After(deadline) {
			return false, tries, nil
		}
		select {
		case <-ctx.Done():
			return false, tries, ctx.Err()
		case <-time.After(interval):
		}
	}
}

// StateFiles lists the files below the deployer's state directory, as paths
// relative to it.
func StateFiles(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, rel)
		}
		return nil
	})
	return out, err
}

// PendingRecords lists the evidence records waiting for upload.
func PendingRecords(stateDir string) ([]string, error) {
	files, err := StateFiles(filepath.Join(stateDir, "pending-upload"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, ".json") {
			out = append(out, f)
		}
	}
	return out, nil
}

// MissingOption reports a scenario input the maintainer must provide.
func MissingOption(name string) error {
	return checks.Unreachable("scenario input "+name, errors.New("not configured for this run"))
}

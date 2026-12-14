// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// Options the conformance runner passes to lab checks.
const (
	// OptionLabFile is the path of the lab description file.
	OptionLabFile = "lab-file"
	// OptionDeployerImage is the deployer image by digest.
	OptionDeployerImage = "deployer-image"
	// OptionDeployerState is the deployer's state directory on this host.
	OptionDeployerState = "deployer-state"
	// OptionContainerEngine is the container engine (default podman).
	OptionContainerEngine = "container-engine"
	// OptionInApply is set when the smoke suite runs inside apply.
	OptionInApply = "in-apply"
	// OptionOperator is the operator name passed to deployer commands.
	OptionOperator = "operator"
)

// OperatorArgs returns the identity arguments of deployer commands.
func OperatorArgs(env *checks.Env) []string {
	op := env.Option(OptionOperator)
	if op == "" {
		op = "conformance"
	}
	return []string{"--operator", op}
}

// Deployer runs deployer commands.
type Deployer interface {
	Run(ctx context.Context, args []string, stdin io.Reader) (DeployerResult, error)
}

// DeployerResult is the outcome of one deployer command.
type DeployerResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// ContainerDeployer runs the deployer image as the deployment guide does:
// the lab configuration directory read-only at /etc/officina, its secrets
// directory at /run/secrets/officina, the state directory at
// /var/lib/officina-bootloader and an in-memory /run/officina.
type ContainerDeployer struct {
	Engine    string
	Image     string
	ConfigDir string
	StateDir  string
	// Env is extra environment of the container (KEY=VALUE), for example
	// the fault point of a test lab.
	Env []string
	// Exec runs the engine; exec.CommandContext when nil.
	Exec func(ctx context.Context, name string, args ...string) *exec.Cmd
}

// Argv returns the engine command line of a deployer command.
func (d *ContainerDeployer) Argv(args []string) []string {
	engine := d.Engine
	if engine == "" {
		engine = "podman"
	}
	argv := []string{engine, "run", "--rm", "-i",
		"-v", d.ConfigDir + ":/etc/officina:ro",
		"-v", filepath.Join(d.ConfigDir, "secrets") + ":/run/secrets/officina:ro",
		"-v", d.StateDir + ":/var/lib/officina-bootloader",
		"--tmpfs", "/run/officina:rw,noexec,nosuid,size=16m",
		"-e", "OFFICINA_DEPLOYER_IMAGE=" + d.Image,
	}
	for _, kv := range d.Env {
		argv = append(argv, "-e", kv)
	}
	argv = append(argv, d.Image)
	return append(argv, args...)
}

// Run runs one deployer command and returns its exit status and output. A
// non-zero exit status is a result, not an error.
func (d *ContainerDeployer) Run(ctx context.Context, args []string, stdin io.Reader) (DeployerResult, error) {
	return RunArgv(ctx, d.Exec, d.Argv(args), stdin)
}

// RunArgv runs a command line with mk (exec.CommandContext when nil) and
// returns its exit status and output.
func RunArgv(ctx context.Context, mk func(ctx context.Context, name string, args ...string) *exec.Cmd, argv []string, stdin io.Reader) (DeployerResult, error) {
	if mk == nil {
		mk = exec.CommandContext
	}
	cmd := mk(ctx, argv[0], argv[1:]...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.Stdin = &out, &errOut, stdin
	err := cmd.Run()
	res := DeployerResult{Stdout: out.Bytes(), Stderr: errOut.Bytes()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	case err != nil:
		return res, checks.Unreachable("deployer container", err)
	}
	return res, nil
}

// lineWriter calls a function for every complete line written to it.
type lineWriter struct {
	buf    bytes.Buffer
	onLine func(string)
	all    *bytes.Buffer
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.all.Write(p)
	w.buf.Write(p)
	for {
		line, err := w.buf.ReadString('\n')
		if err != nil {
			w.buf.Reset()
			w.buf.WriteString(line)
			return len(p), nil
		}
		w.onLine(strings.TrimRight(line, "\n"))
	}
}

// RunStream runs a deployer command and calls onLine for every line of its
// standard output and standard error as it arrives.
func (d *ContainerDeployer) RunStream(ctx context.Context, args []string, stdin io.Reader, onLine func(string)) (DeployerResult, error) {
	argv := d.Argv(args)
	mk := d.Exec
	if mk == nil {
		mk = exec.CommandContext
	}
	cmd := mk(ctx, argv[0], argv[1:]...)
	var out, errOut bytes.Buffer
	cmd.Stdout = &lineWriter{onLine: onLine, all: &out}
	cmd.Stderr = &lineWriter{onLine: onLine, all: &errOut}
	cmd.Stdin = stdin
	err := cmd.Run()
	res := DeployerResult{Stdout: out.Bytes(), Stderr: errOut.Bytes()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	case err != nil:
		return res, checks.Unreachable("deployer container", err)
	}
	return res, nil
}

// NewDeployer builds the deployer of a lab run from the runner's options.
func NewDeployer(env *checks.Env) (Deployer, error) {
	img := env.Option(OptionDeployerImage)
	if img == "" {
		return nil, checks.Unreachable("deployer", errors.New("no deployer image for this run"))
	}
	if env.Lab.ConfigPath == "" {
		return nil, checks.Unreachable("deployer", errors.New("no lab configuration for this run"))
	}
	cfgDir := filepath.Dir(env.Lab.ConfigPath)
	state := env.Option(OptionDeployerState)
	if state == "" {
		state = filepath.Join(filepath.Dir(cfgDir), "state")
	}
	return &ContainerDeployer{Engine: env.Option(OptionContainerEngine), Image: img, ConfigDir: cfgDir, StateDir: state}, nil
}

// LabDriver is the lab driver and description of a lab run.
type LabDriver struct {
	File   *driver.LabFile
	Driver driver.Driver
	// Remote runs read-only commands on the servers.
	Remote driver.Runner
}

// NewLabDriver loads the lab file named by the runner and connects the
// driver over SSH with the lab's pinned host keys.
func NewLabDriver(env *checks.Env) (*LabDriver, error) {
	path := env.Option(OptionLabFile)
	if path == "" {
		return nil, checks.Unreachable("lab driver", errors.New("no lab file for this run"))
	}
	f, err := driver.LoadLab(path)
	if err != nil {
		return nil, fmt.Errorf("lab file: %w", err)
	}
	ssh, err := driver.NewSSHRunner(driver.SSHConfig{User: f.Access.User, KeyFile: f.Access.SSHPrivateKey, KnownHosts: f.Access.KnownHosts})
	if err != nil {
		return nil, checks.Unreachable("lab servers", err)
	}
	return &LabDriver{File: f, Driver: driver.New(f, ssh, driver.LocalRunner{}, driver.ExecCommand), Remote: ssh}, nil
}

// ActiveServers returns the lab's servers that are not spares.
func ActiveServers(f *driver.LabFile) []driver.Server {
	var out []driver.Server
	for _, s := range f.Servers {
		if !s.Spare {
			out = append(out, s)
		}
	}
	return out
}

// Host strips an optional port from a server address.
func Host(address string) string {
	if i := strings.LastIndex(address, ":"); i > 0 && !strings.Contains(address[i+1:], "]") && strings.Count(address, ":") == 1 {
		return address[:i]
	}
	return address
}

// ReadTextFile reads a small text file named by an option (for example a
// credential file in the run's in-memory directory). The content is never
// printed by the callers.
func ReadTextFile(env *checks.Env, option string) (string, error) {
	p := env.Option(option)
	if p == "" {
		return "", checks.Unreachable(option, errors.New("not configured for this run"))
	}
	b, err := os.ReadFile(p) //nolint:gosec // named by the runner
	if err != nil {
		return "", checks.Unreachable(option, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package unsealrecovery is the conformance scenario conf.unseal-recovery:
// with the unseal key file deleted on every server and the servers
// restarted, the secret store stays sealed; recover-unseal-key refuses a
// recovery share typed in place of an unseal-key share, naming its set, and
// three unseal-key shares typed at a terminal unseal it; smoke then passes.
package unsealrecovery

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.unseal-recovery"

// Check is the registration of conf.unseal-recovery.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// UnsealKeyPath is the static unseal key file on every server.
const UnsealKeyPath = "/var/lib/officina/openbao-unseal/unseal.key"

// Threshold is the number of shares that rebuild the key.
const Threshold = 3

// The documented recovery commands: both recover-unseal-key forms read the
// shares at the terminal; smoke confirms the platform is healthy again.
const (
	FormRecoverOperator = `officina-bootloader recover-unseal-key --operator "<your name>"`
	FormRecover         = `officina-bootloader recover-unseal-key`
	FormSmoke           = `officina-bootloader smoke`
)

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = []string{FormRecoverOperator, FormRecover, FormSmoke}

// Source drives the lab.
type Source interface {
	Servers() []string
	Shares() (confkit.Shares, error)
	DeleteFile(ctx context.Context, server, path string) error
	Reboot(ctx context.Context, server string) error
	// Sealed waits for the secret store to answer and reports whether it is sealed.
	Sealed(ctx context.Context) (bool, error)
	// WaitUnsealed waits until the secret store is unsealed.
	WaitUnsealed(ctx context.Context, timeout time.Duration) (bool, error)
	WaitSmoke(ctx context.Context, timeout time.Duration) (bool, error)
	// RunDocumented runs the documented recover-unseal-key, typing the
	// input at its terminal, and the documented smoke.
	confkit.Documented
}

func typed(lines []string) confkit.DocsInput {
	return confkit.DocsInput{Stdin: strings.Join(lines, "\n") + "\n", User: confkit.UserAdmin}
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return labSource{lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

// Evaluate removes the key, checks the store stays sealed and recovers it.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	docs := &confkit.Docs{}
	shares, err := src.Shares()
	if err != nil {
		return checks.Report{}, err
	}
	if len(shares.UnsealKey) < Threshold || len(shares.Recovery) == 0 {
		return checks.Report{}, errors.New("the hand-over files on the state volume do not hold three unseal-key shares and a recovery share")
	}
	for _, s := range src.Servers() {
		if err := src.DeleteFile(ctx, s, UnsealKeyPath); err != nil {
			return checks.Report{}, err
		}
	}
	for _, s := range src.Servers() {
		if err := src.Reboot(ctx, s); err != nil {
			return checks.Report{}, err
		}
	}
	sealed, err := src.Sealed(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if !sealed {
		p.Addf("the secret store unsealed itself without its key file")
	}

	wrong, err := src.RunDocumented(ctx, FormRecoverOperator, typed([]string{shares.Recovery[0]}))
	if err != nil {
		return checks.Report{}, err
	}
	out := append(append([]byte{}, wrong.Stdout...), wrong.Stderr...)
	namesSet := bytes.Contains(bytes.ToLower(out), []byte("recovery"))
	echoed := strings.Contains(string(out), shares.Recovery[0])
	if wrong.ExitCode == 0 || !namesSet {
		p.Addf("a recovery share typed as an unseal-key share was not refused with a message naming its set (exit %d)", wrong.ExitCode)
	}
	if echoed {
		p.Addf("the refusal printed the share")
	}
	if wrong.ExitCode != 0 && namesSet && !echoed {
		docs.Ran(FormRecoverOperator)
	}

	right, ok, err := docs.Run(ctx, src, FormRecover, typed(shares.UnsealKey[:Threshold]))
	if err != nil {
		return checks.Report{}, err
	}
	if !ok {
		p.Addf("recover-unseal-key with three unseal-key shares exited %d", right.ExitCode)
	}
	unsealed, err := src.WaitUnsealed(ctx, 15*time.Minute)
	if err != nil {
		return checks.Report{}, err
	}
	if !unsealed {
		p.Addf("the secret store is still sealed after the recovery")
	}
	smoke, err := src.WaitSmoke(ctx, 30*time.Minute)
	if err != nil {
		return checks.Report{}, err
	}
	if !smoke {
		p.Addf("the smoke suite does not pass after the recovery")
	} else if res, ok, err := docs.Run(ctx, src, FormSmoke, confkit.DocsInput{User: confkit.UserAdmin}); err != nil {
		return checks.Report{}, err
	} else if !ok {
		p.Addf("the documented smoke after the recovery exited %d", res.ExitCode)
	}
	d := map[string]any{
		"sealedWithoutKey": sealed, "wrongSetRefused": wrong.ExitCode != 0 && namesSet,
		"recoverExit": right.ExitCode, "unsealed": unsealed, "smokePassed": smoke,
	}
	docs.Into(d)
	return p.Report(d), nil
}

type labSource struct{ lab *confkit.Lab }

func (s labSource) Servers() []string { return s.lab.Servers() }
func (s labSource) Shares() (confkit.Shares, error) {
	return confkit.ReadShares(s.lab.StateDir())
}
func (s labSource) DeleteFile(ctx context.Context, server, path string) error {
	return s.lab.Driver.DeleteFile(ctx, server, path)
}
func (s labSource) Reboot(ctx context.Context, server string) error {
	return s.lab.Driver.Reboot(ctx, server)
}

func (s labSource) sealed(ctx context.Context) (bool, error) {
	k, err := s.lab.Kube()
	if err != nil {
		return true, err
	}
	return confkit.OpenBaoSealed(ctx, k)
}

// Sealed waits up to 20 minutes for a seal status after the reboot.
func (s labSource) Sealed(ctx context.Context) (bool, error) {
	deadline := time.Now().Add(20 * time.Minute)
	for {
		sealed, err := s.sealed(ctx)
		if err == nil {
			return sealed, nil
		}
		if time.Now().After(deadline) {
			return true, err
		}
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-time.After(30 * time.Second):
		}
	}
}

func (s labSource) WaitUnsealed(ctx context.Context, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		if sealed, err := s.sealed(ctx); err == nil && !sealed {
			return true, nil
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(15 * time.Second):
		}
	}
}

func (s labSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.lab.RunDocumented(ctx, form, in)
}

func (s labSource) WaitSmoke(ctx context.Context, timeout time.Duration) (bool, error) {
	ok, _, err := confkit.WaitSmoke(ctx, s.lab, timeout, time.Minute)
	return ok, err
}

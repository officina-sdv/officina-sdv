// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package restartall is the conformance scenario conf.restart-all: after all
// servers are power-cycled at once, three times, the smoke suite passes each
// time with no manual step, with the secret store unsealed, every
// application Synced and Healthy and Ceph HEALTH_OK.
package restartall

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.restart-all"

// Check is the registration of conf.restart-all.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run, NeedsServers: true}

// Cycles is the number of simultaneous power cycles.
const Cycles = 3

// RecoveryTimeout is how long the lab may take to pass the smoke suite again.
const RecoveryTimeout = 45 * time.Minute

// Source drives the lab.
type Source interface {
	Servers() []string
	PowerCycle(ctx context.Context, server string) error
	// WaitSmoke waits until the smoke suite passes or the timeout ends.
	WaitSmoke(ctx context.Context, timeout time.Duration) (bool, error)
	Health(ctx context.Context) (confkit.Health, error)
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

// Cycle is the result of one power cycle.
type Cycle struct {
	Cycle       int            `json:"cycle"`
	SmokePassed bool           `json:"smokePassed"`
	Health      confkit.Health `json:"health"`
}

// CycleAll power-cycles every server at the same time.
func CycleAll(ctx context.Context, servers []string, cycle func(context.Context, string) error) error {
	var wg sync.WaitGroup
	errs := make([]error, len(servers))
	for i, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = cycle(ctx, s)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// Evaluate power-cycles the lab Cycles times.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	cycles := []Cycle{}
	for i := 1; i <= Cycles; i++ {
		if err := CycleAll(ctx, src.Servers(), src.PowerCycle); err != nil {
			return checks.Report{}, err
		}
		ok, err := src.WaitSmoke(ctx, RecoveryTimeout)
		if err != nil {
			return checks.Report{}, err
		}
		h, err := src.Health(ctx)
		if err != nil {
			return checks.Report{}, err
		}
		c := Cycle{Cycle: i, SmokePassed: ok, Health: h}
		if !ok {
			p.Addf("cycle %d: the smoke suite did not pass within %s", i, RecoveryTimeout)
		}
		if !h.OK() {
			p.Addf("cycle %d: OpenBao unsealed %t, applications Synced/Healthy %t, Ceph %q", i, h.OpenBaoUnsealed, h.AppsHealthy, h.CephHealth)
		}
		cycles = append(cycles, c)
	}
	return p.Report(map[string]any{"cycles": cycles}), nil
}

type labSource struct{ lab *confkit.Lab }

func (s labSource) Servers() []string { return s.lab.Servers() }
func (s labSource) PowerCycle(ctx context.Context, server string) error {
	return s.lab.Driver.PowerCycle(ctx, server)
}
func (s labSource) WaitSmoke(ctx context.Context, timeout time.Duration) (bool, error) {
	ok, _, err := confkit.WaitSmoke(ctx, s.lab, timeout, time.Minute)
	return ok, err
}
func (s labSource) Health(ctx context.Context) (confkit.Health, error) { return s.lab.LabHealth(ctx) }

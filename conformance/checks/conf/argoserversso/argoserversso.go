// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package argoserversso is the conformance scenario conf.argo-server-sso: on
// a first install from scratch the workflow server's single sign-on secret
// exists before the server needs it, so no wave stalls: if the server needs
// the secret to start, it is deployed in wave 5 with the handshake sso job as
// its PreSync hook; the root application reaches Healthy.
package argoserversso

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.argo-server-sso"

// Check is the registration of conf.argo-server-sso.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// StallLimit is how long an application may stay unhealthy before its wave
// counts as stalled.
const StallLimit = 30 * time.Minute

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// Install is what a fresh install showed for waves 4 and 5.
type Install struct {
	// ServerNeedsSecret is true when argo-server cannot start without its
	// single sign-on secret.
	ServerNeedsSecret bool `json:"serverNeedsSecret"`
	// ServerWave is the sync wave of the Application that runs argo-server.
	ServerWave int `json:"serverWave"`
	// SSOJobPreSync is true when the handshake sso job is a PreSync hook of
	// that Application.
	SSOJobPreSync bool `json:"ssoJobPreSync"`
	// Stalled lists applications of waves 4 and 5 unhealthy longer than
	// StallLimit.
	Stalled     []string `json:"stalled"`
	RootHealthy bool     `json:"rootHealthy"`
}

// Source drives the lab.
type Source interface {
	// FreshInstall resets the lab, installs it and watches the wave-4 and
	// wave-5 applications.
	FreshInstall(ctx context.Context) (Install, error)
}

var newSource = func(_ context.Context, env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

// Evaluate installs the lab and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	in, err := src.FreshInstall(ctx)
	if errors.Is(err, ErrUnavailable) {
		p.Addf("%v", err)
		return p.Report(map[string]any{"install": in}), nil
	}
	if err != nil {
		return checks.Report{}, err
	}
	if in.ServerNeedsSecret && (in.ServerWave != 5 || !in.SSOJobPreSync) {
		p.Addf("argo-server needs its single sign-on secret but runs in wave %d with the sso job as PreSync hook %t (want wave 5 and true)", in.ServerWave, in.SSOJobPreSync)
	}
	for _, a := range in.Stalled {
		p.Addf("application %s stalled for more than %s", a, StallLimit)
	}
	if !in.RootHealthy {
		p.Addf("the root application did not reach Healthy")
	}
	return p.Report(map[string]any{"install": in}), nil
}

// LabSource drives a lab. The waves 4 and 5 come after the S3 gate and with
// single sign-on; until then FreshInstall reports ErrUnavailable.
type LabSource struct {
	Lab *confkit.Lab
}

// FreshInstall implements Source.
func (s *LabSource) FreshInstall(context.Context) (Install, error) {
	return Install{}, fmt.Errorf("%w: needs the GitOps waves 4 and 5 and the handshake sso job", ErrUnavailable)
}

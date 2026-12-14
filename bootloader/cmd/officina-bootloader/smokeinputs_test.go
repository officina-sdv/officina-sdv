// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/gitops"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/replan"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/secretage"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/signatures"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/sts"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/versions"
)

// The smoke checks get from the deployer what the conformance runner gives
// them: the lab's revision, whether they run inside apply and the registry
// reader of the run, when it has one.
func TestSmokeEnvCarriesTheRunsInputs(t *testing.T) {
	cfg := labConfig(t)
	cfg.Git.Revision = "0123456789abcdef0123456789abcdef01234567"
	in := smokeInput{Config: cfg, RunID: "01RUN", Kubeconfig: "/run/officina/01RUN/kubeconfig", InApply: true,
		RegistryReader: "/run/officina/01RUN/registry-reader", StateDir: "/var/lib/officina",
		RecordHeader: "/run/officina/01RUN/record-header.json", CAFile: "/etc/officina/lab-ca.crt"}
	env, err := smokeEnv(in)
	if err != nil {
		t.Fatal(err)
	}
	for opt, want := range map[string]string{
		gitops.OptionGitRevision:       cfg.Git.Revision,
		labkit.OptionInApply:           "true",
		labkit.OptionHarborCredentials: in.RegistryReader,
		// smoke.install-duration reads install-state.json there.
		labkit.OptionDeployerState: in.StateDir,
		// smoke.signatures takes this run's signing key from there when no
		// record is stored yet.
		signatures.OptionRecordHeader: in.RecordHeader,
		// cosign, run by smoke.signatures, trusts the lab CA from there.
		signatures.OptionCAFile: in.CAFile,
	} {
		if got := env.Option(opt); got != want {
			t.Errorf("option %s = %q, want %q", opt, got, want)
		}
	}
	if env.Kube.Kubeconfig != in.Kubeconfig || env.RunID != in.RunID || env.Lab.Name != cfg.Lab.Name || env.Lab.DNSZone != cfg.Lab.DNSZone {
		t.Errorf("env %+v", env)
	}

	// smoke.secret-age takes the install's stage-3 start from this run on a
	// first install.
	in.Stage3StartedAt = time.Date(2026, 11, 26, 9, 35, 0, 0, time.UTC)
	env, err = smokeEnv(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := env.Option(secretage.OptionStage3StartedAt); got != "2026-11-26T09:35:00Z" {
		t.Errorf("option %s = %q", secretage.OptionStage3StartedAt, got)
	}

	in.InApply, in.RegistryReader, in.RecordHeader, in.Stage3StartedAt = false, "", "", time.Time{}
	env, err = smokeEnv(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, opt := range []string{labkit.OptionInApply, labkit.OptionHarborCredentials, signatures.OptionRecordHeader, secretage.OptionStage3StartedAt} {
		if got := env.Option(opt); got != "" {
			t.Errorf("outside apply, without a registry reader: option %s = %q", opt, got)
		}
	}
}

// smoke.replan and smoke.versions use the deployer's own planner and
// manifest, run in-process, instead of a deployer container the run cannot
// start.
func TestSmokeChecksPlanAndListVersionsInProcess(t *testing.T) {
	in := smokeInput{
		Plan: func(context.Context) (replan.Summary, error) {
			return replan.Summary{GitOpsChanges: 2}, nil
		},
		Versions: func(context.Context) (versions.Manifest, error) {
			return versions.Manifest{Components: []json.RawMessage{json.RawMessage(`{"name":"cilium"}`)}}, nil
		},
	}
	restore := useInProcessDeployer(in)
	defer restore()
	env := &checks.Env{Options: map[string]string{}}
	pl, err := replan.NewPlanner(env)
	if err != nil {
		t.Fatalf("planner without a deployer image: %v", err)
	}
	s, err := pl.Plan(context.Background())
	if err != nil || s.GitOpsChanges != 2 {
		t.Errorf("plan %+v, %v", s, err)
	}
	b, err := versions.NewBuilder(env)
	if err != nil {
		t.Fatalf("manifest builder without a deployer image: %v", err)
	}
	m, err := b.Build(context.Background())
	if err != nil || len(m.Components) != 1 {
		t.Errorf("manifest %+v, %v", m, err)
	}
	restore()
	if _, err := replan.NewPlanner(env); err == nil {
		t.Error("the in-process planner outlived its run")
	}
}

// smoke.sts probes the deployer's evidence roles with the signed-in
// operator's token of the run, kept by the session; the conformance runner
// has none.
func TestSmokeStsGetsTheOperatorsToken(t *testing.T) {
	if sts.OperatorToken != nil {
		t.Fatal("an operator token outside a deployer run")
	}
	in := smokeInput{OperatorToken: func(context.Context) (string, error) { return "operator-token", nil }}
	restore := useInProcessDeployer(in)
	if sts.OperatorToken == nil {
		t.Fatal("smoke.sts has no operator token inside the deployer")
	}
	if tok, err := sts.OperatorToken(context.Background()); err != nil || tok != "operator-token" {
		t.Errorf("operator token %q, %v", tok, err)
	}
	restore()
	if sts.OperatorToken != nil {
		t.Error("the operator token outlived its run")
	}

	// apply hands its session's token over.
	e := installedLab(t)
	if r := e.runApply(fullStages(&stageLog{})); r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if len(e.smokeInputs) != 1 || e.smokeInputs[0].OperatorToken == nil {
		t.Fatalf("apply's smoke input has no operator token: %+v", e.smokeInputs)
	}
}

// apply's stage 5 runs the suite inside apply, with the session's planner
// and manifest; the smoke command runs it outside apply.
func TestApplyGivesTheSmokeSuiteItsSession(t *testing.T) {
	e := installedLab(t)
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if len(e.smokeInputs) != 1 {
		t.Fatalf("smoke inputs %d", len(e.smokeInputs))
	}
	in := e.smokeInputs[0]
	if !in.InApply || in.Plan == nil || in.Versions == nil {
		t.Fatalf("apply's smoke input: in apply %t, planner %t, manifest %t", in.InApply, in.Plan != nil, in.Versions != nil)
	}
	m, err := in.Versions(context.Background())
	if err != nil || len(m.Components) == 0 {
		t.Errorf("in-process manifest: %d components, %v", len(m.Components), err)
	}
	// The state volume and this run's record header, with the signing key
	// the run's record carries, which smoke.signatures accepts as its key
	// source when no record is stored yet.
	if in.StateDir != e.state {
		t.Errorf("state directory %q, want %q", in.StateDir, e.state)
	}
	// This run's stage-3 start (the test clock's time).
	if want := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC); !in.Stage3StartedAt.Equal(want) {
		t.Errorf("stage-3 start %s, want %s", in.Stage3StartedAt, want)
	}
	if len(e.smokeHeaders) != 1 {
		t.Fatalf("record header files at smoke time: %d", len(e.smokeHeaders))
	}
	var h signatures.Header
	if err := json.Unmarshal(e.smokeHeaders[0], &h); err != nil {
		t.Fatalf("record header: %v", err)
	}
	if k, err := signatures.SelectKey(nil, &h); err != nil || k.Source != signatures.SourceCurrentRun {
		t.Errorf("record header key: %+v, %v", k, err)
	}

	e = installedLab(t)
	if r := e.run("smoke"); r.code != exitOK {
		t.Fatalf("smoke exit %d; stderr %s", r.code, r.stderr)
	}
	if len(e.smokeInputs) != 1 || e.smokeInputs[0].InApply || e.smokeInputs[0].Plan == nil {
		t.Errorf("the smoke command's input: %+v", e.smokeInputs)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/gitops"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/replan"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/secretage"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/signatures"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/sts"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/versions"
)

// suiteSmoke runs the public smoke suite from the deployer image against the
// running lab with the run's cluster credential, then removes the run's test
// data. The checks read the repository files they need from the image,
// which is laid out like the repository.
func suiteSmoke(ctx context.Context, in smokeInput) (smokeOutcome, error) {
	env, err := smokeEnv(in)
	if err != nil {
		return smokeOutcome{}, err
	}
	defer useInProcessDeployer(in)()
	// The run hygiene after the last check removes the run's test data,
	// ephemeral users of the run included (through the conformance client,
	// where the lab has one); the stable smoke users stay.
	var cleaner smoke.Cleaner
	if k, err := labkit.NewKube(env); err == nil {
		c := smoke.KubeCleaner{Kube: k}
		if admin, err := labkit.NewSmokeAdmin(ctx, env, k); err == nil {
			c.Users = admin
		}
		cleaner = c
	}
	res, _ := smoke.Run(ctx, env, cleaner)
	out := smokeOutcome{Passed: res.Verdict == checks.Pass, Checks: make([]evidence.CheckResult, 0, len(res.Checks))}
	for _, r := range res.Checks {
		out.Checks = append(out.Checks, evidence.CheckResult{
			Name: r.Name, Suite: string(r.Suite), Verdict: string(r.Verdict),
			StartedAt: r.StartedAt, EndedAt: r.EndedAt, Details: r.Details, Observations: r.Observations,
		})
	}
	return out, nil
}

// smokeEnv is what the smoke checks of a run may use: the lab, the run's
// cluster credential, the lab CA, the lab's revision, whether the suite runs
// inside apply and the run's read-only registry account.
func smokeEnv(in smokeInput) (*checks.Env, error) {
	if in.Kubeconfig == "" {
		return nil, errors.New("the smoke suite needs the run's cluster credential")
	}
	env := &checks.Env{
		RunID:    in.RunID,
		RepoRoot: shareDir,
		// The target is left to the checks, which read it from the lab's
		// record (ConfigMap officina-gateway/lab-profile); the profile's
		// exclusions of check parts come from its file.
		Lab:     checks.Lab{Name: in.Config.Lab.Name, DNSZone: in.Config.Lab.DNSZone, ConfigPath: in.ConfigPath, Profile: in.Config.Profile},
		Kube:    checks.KubeCredential{Kubeconfig: in.Kubeconfig},
		Options: map[string]string{gitops.OptionGitRevision: in.Config.Git.Revision},
	}
	if in.InApply {
		env.Options[labkit.OptionInApply] = "true"
	}
	if in.RegistryReader != "" {
		env.Options[labkit.OptionHarborCredentials] = in.RegistryReader
	}
	if in.StateDir != "" {
		env.Options[labkit.OptionDeployerState] = in.StateDir
	}
	if in.RecordHeader != "" {
		env.Options[signatures.OptionRecordHeader] = in.RecordHeader
	}
	if in.CAFile != "" {
		env.Options[signatures.OptionCAFile] = in.CAFile
	}
	if !in.Stage3StartedAt.IsZero() {
		env.Options[secretage.OptionStage3StartedAt] = in.Stage3StartedAt.UTC().Format(time.RFC3339)
	}
	profile, err := config.LoadProfile(profilesDir, in.Config.Profile)
	if err != nil {
		return nil, err
	}
	for _, n := range profile.NotApplicable {
		if n.Part != "" {
			env.Lab.NotApplicable = append(env.Lab.NotApplicable, checks.NotApplicableEntry{Name: n.Name, Part: n.Part, Reason: n.Reason, Detail: n.Detail})
		}
	}
	if pem, err := os.ReadFile(in.CAFile); err == nil { //nolint:gosec // the lab configuration's CA file
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(pem) {
			env.RootCAs = pool
		}
	}
	return env, nil
}

// useInProcessDeployer lets smoke.replan and smoke.versions use the
// session's planner and manifest instead of a deployer container, which a
// run inside the deployer cannot start, and gives smoke.sts the run's
// signed-in operator's token. The returned function restores the checks'
// own ways.
func useInProcessDeployer(in smokeInput) func() {
	planner, builder, operator := replan.NewPlanner, versions.NewBuilder, sts.OperatorToken
	if in.Plan != nil {
		replan.NewPlanner = func(*checks.Env) (replan.Planner, error) { return replan.PlannerFunc(in.Plan), nil }
	}
	if in.Versions != nil {
		versions.NewBuilder = func(*checks.Env) (versions.Builder, error) { return versions.BuilderFunc(in.Versions), nil }
	}
	if in.OperatorToken != nil {
		sts.OperatorToken = in.OperatorToken
	}
	return func() { replan.NewPlanner, versions.NewBuilder, sts.OperatorToken = planner, builder, operator }
}

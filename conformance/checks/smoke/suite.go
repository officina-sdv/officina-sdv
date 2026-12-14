// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package smoke

import (
	"context"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/audit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/cluster"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/evidenceworm"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/foundationonly"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/gitops"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/imagescan"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/installduration"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/netpol"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/pss"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/replan"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/secretage"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/signatures"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/sso"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/sts"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/tls"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/versions"
)

// Checks returns the smoke checks in the order the suite runs them.
func Checks() []checks.Check {
	return []checks.Check{
		cluster.Check,
		gitops.Check,
		foundationonly.Check,
		replan.Check,
		versions.Check,
		tls.Check,
		sts.Check,
		netpol.Check,
		pss.Check,
		signatures.Check,
		imagescan.Check,
		evidenceworm.Check,
		sso.Check,
		secretage.Check,
		audit.Check,
		installduration.Check,
	}
}

func init() {
	for _, c := range Checks() {
		checks.Register(c)
	}
}

// Run runs every smoke check in order, then removes the run's test data.
func Run(ctx context.Context, env *checks.Env, cleaner Cleaner) (checks.SmokeResult, HygieneResult) {
	var results []checks.Result
	for _, c := range Checks() {
		results = append(results, checks.Execute(ctx, c, env))
	}
	var h HygieneResult
	if cleaner != nil {
		h = Hygiene(ctx, cleaner, env.RunID)
	}
	return checks.Summarize(results), h
}

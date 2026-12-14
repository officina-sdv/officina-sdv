// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke"
)

// labCleaner removes a run's test data through the run's cluster
// credential, and its smoke users through the conformance client where the
// lab has one.
func labCleaner(ctx context.Context, env *checks.Env) (smoke.Cleaner, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	c := smoke.KubeCleaner{Kube: k}
	admin, err := labkit.NewSmokeAdmin(ctx, env, k)
	switch {
	case errors.Is(err, labkit.ErrNeedsConformance):
	case err != nil:
		return nil, err
	default:
		c.Users = admin
	}
	return c, nil
}

// hygiene removes the run's test data after its last check, ephemeral users
// of the run included (the stable smoke users stay). It reports whether it
// succeeded; a lab it cannot reach has no test data of the run to remove.
func (a *app) hygiene(ctx context.Context, env *checks.Env) bool {
	mk := a.cleaner
	if mk == nil {
		mk = labCleaner
	}
	c, err := mk(ctx, env)
	var ue *checks.UnreachableError
	switch {
	case errors.As(err, &ue):
		fmt.Fprintf(a.stdout, "hygiene: skipped, %v\n", err)
		return true
	case err != nil:
		fmt.Fprintf(a.stderr, "hygiene: %v\n", err)
		return false
	case c == nil:
		return true
	}
	h := smoke.Hygiene(ctx, c, env.RunID)
	fmt.Fprintf(a.stdout, "hygiene: removed users [%s], objects [%s]\n", strings.Join(h.Users, ", "), strings.Join(h.Objects, ", "))
	for _, f := range h.Failures {
		fmt.Fprintf(a.stderr, "hygiene: %s\n", f)
	}
	return len(h.Failures) == 0
}

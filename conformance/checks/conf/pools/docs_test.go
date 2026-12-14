// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package pools

import (
	"context"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// PoolInput runs documented commands with the configuration that puts the
// spare in the pool.
func (f *fakeLab) PoolInput(pool string) (confkit.DocsInput, func(), error) {
	return confkit.DocsInput{ConfigDir: "variant-" + pool}, func() {}, nil
}

// RunDocumented answers the documented plan and apply like the fake's own.
func (f *fakeLab) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	pool := strings.TrimPrefix(in.ConfigDir, "variant-")
	switch confkittest.DeployerArgs(form, nil)[0] {
	case "apply":
		return f.Apply(ctx, pool)
	default:
		return labkit.DeployerResult{}, nil
	}
}

// The scenario runs the documented plan and apply of the node pool page with
// the spare in its pool, and reports them.
func TestPoolsRunTheDocumentedCommands(t *testing.T) {
	f := &fakeLab{}
	r := evalFake(t, f)
	if r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
	confkittest.RequireForms(t, r, DocsCommands)
	if f.pool != MovePool {
		t.Errorf("spare ends in %q", f.pool)
	}
}

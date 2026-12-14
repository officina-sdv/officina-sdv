// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner_test

import (
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// Drift is a difference not caused by a configuration or revision change:
// it is decided against the configuration hash and revision of the latest
// evidence record, and listed apart from the changes that revert it.
func TestDriftAgainstTheLatestRecord(t *testing.T) {
	h := header()
	same := &planner.Baseline{ConfigHash: h.ConfigHash, GitRevision: h.GitRevision}

	p := build(t, "drift", planner.Environment{})
	planner.ApplyBaseline(p, same)
	if len(p.Drift) != 2 || p.ChangeCount != 2 {
		t.Fatalf("unchanged configuration and revision: drift %v, changes %d; want 2 and 2", p.Drift, p.ChangeCount)
	}
	for _, c := range p.GitOps.Changes {
		if !strings.HasPrefix(c.Reason, "drift") {
			t.Errorf("GitOps change %v is not reported as reverting drift", c)
		}
	}

	// A new revision explains the out-of-sync Application: no GitOps drift,
	// the change stays with the revision as its reason. The refreshed
	// infrastructure difference is drift whatever the revision.
	for _, b := range []*planner.Baseline{
		{ConfigHash: h.ConfigHash, GitRevision: "fedcba9876543210fedcba9876543210fedcba98"},
		{ConfigHash: "sha256:" + strings.Repeat("e", 64), GitRevision: h.GitRevision},
	} {
		p := build(t, "drift", planner.Environment{})
		planner.ApplyBaseline(p, b)
		if p.ChangeCount != 2 {
			t.Errorf("changes %d, want 2", p.ChangeCount)
		}
		for _, d := range p.Drift {
			if d.Layer == planner.LayerGitOps {
				t.Errorf("baseline %+v: GitOps drift %v although the configuration or revision changed", b, d)
			}
		}
		if len(p.Drift) != 1 || p.Drift[0].Layer != planner.LayerInfrastructure {
			t.Errorf("baseline %+v: drift %v, want the infrastructure drift only", b, p.Drift)
		}
		for _, c := range p.GitOps.Changes {
			if strings.HasPrefix(c.Reason, "drift") {
				t.Errorf("baseline %+v: GitOps change %v still reported as drift", b, c)
			}
		}
	}

	// Without a stored record (a first installation) nothing is reclassified.
	p = build(t, "drift", planner.Environment{})
	planner.ApplyBaseline(p, nil)
	if len(p.Drift) != 2 {
		t.Errorf("no baseline: drift %v", p.Drift)
	}
}

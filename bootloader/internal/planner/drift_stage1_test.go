// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner_test

import (
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

func stage1Plan() *planner.Plan {
	h := header()
	return &planner.Plan{
		ConfigHash: h.ConfigHash, GitRevision: h.GitRevision,
		Infrastructure: planner.Infrastructure{Changes: []planner.InfraChange{
			{Stage: "stage1", Resource: "node2/node_pools : Label and taint the node", Action: planner.ActionUpdate, Reason: "changed"},
			{Stage: "stage4", Resource: "secret/sso-harbor", Action: planner.ActionUpdate, Reason: "max age exceeded"},
		}},
		Drift:       []planner.Drift{},
		ChangeCount: 2,
	}
}

// Ansible check mode finds a hand-made change on a server (a node label
// edited by hand) as a stage-1 change. With the configuration and revision
// of the latest installation nothing explains it, so it is drift; a due
// secret rotation is not.
func TestStage1ChangesAreDriftOfTheSameInstallation(t *testing.T) {
	h := header()
	p := stage1Plan()
	planner.ApplyBaseline(p, &planner.Baseline{ConfigHash: h.ConfigHash, GitRevision: h.GitRevision})
	if len(p.Drift) != 1 || p.Drift[0] != (planner.Drift{Layer: planner.LayerInfrastructure, Stage: "stage1", Resource: "node2/node_pools : Label and taint the node"}) {
		t.Errorf("drift %v, want the stage-1 change only", p.Drift)
	}
	if !strings.HasPrefix(p.Infrastructure.Changes[0].Reason, "drift") {
		t.Errorf("stage-1 change %v is not reported as reverting drift", p.Infrastructure.Changes[0])
	}
	if p.Infrastructure.Changes[1].Reason != "max age exceeded" || p.ChangeCount != 2 {
		t.Errorf("other changes touched: %v (%d)", p.Infrastructure.Changes, p.ChangeCount)
	}

	// A new configuration explains the stage-1 change; without a stored
	// record nothing is reclassified.
	for _, b := range []*planner.Baseline{{ConfigHash: "sha256:" + strings.Repeat("e", 64), GitRevision: h.GitRevision}, nil} {
		p := stage1Plan()
		planner.ApplyBaseline(p, b)
		if len(p.Drift) != 0 || p.Infrastructure.Changes[0].Reason != "changed" {
			t.Errorf("baseline %+v: drift %v, changes %v", b, p.Drift, p.Infrastructure.Changes)
		}
	}
}

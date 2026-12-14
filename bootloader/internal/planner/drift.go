// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner

import "strings"

// Baseline is what the latest stored evidence record installed: the
// configuration hash and the Git revision.
type Baseline struct {
	ConfigHash  string
	GitRevision string
}

// ReasonSinceLastInstall is the reason of a GitOps change that a
// configuration or revision change explains.
const ReasonSinceLastInstall = "configuration or revision changed since the last installation"

// ReasonServerDrift is the reason of a stage-1 change that nothing but a
// hand-made change on a server explains.
const ReasonServerDrift = "drift: changed on the server outside the deployer, reverted"

// ApplyBaseline decides drift against the latest installation: an
// Application out of sync, or a stage-1 change found by Ansible check mode or
// the add-on diff, is drift only when the configuration hash and the
// revision are those of the baseline; otherwise the change is explained by
// the new configuration or revision and stays a change. Infrastructure drift
// found by a refresh is drift whatever the baseline. Without a baseline (no
// stored record yet) nothing is reclassified.
func ApplyBaseline(p *Plan, b *Baseline) {
	if p == nil || b == nil {
		return
	}
	if b.ConfigHash == p.ConfigHash && b.GitRevision == p.GitRevision {
		for i, c := range p.Infrastructure.Changes {
			if c.Stage != AnsibleStages[0] || strings.HasPrefix(c.Reason, "drift") {
				continue
			}
			p.Infrastructure.Changes[i].Reason = ReasonServerDrift
			p.Drift = append(p.Drift, Drift{Layer: LayerInfrastructure, Stage: c.Stage, Resource: c.Resource})
		}
		return
	}
	kept := p.Drift[:0]
	for _, d := range p.Drift {
		if d.Layer != LayerGitOps {
			kept = append(kept, d)
		}
	}
	p.Drift = kept
	for i, c := range p.GitOps.Changes {
		if strings.HasPrefix(c.Reason, "drift") {
			p.GitOps.Changes[i].Reason = ReasonSinceLastInstall
		}
	}
}

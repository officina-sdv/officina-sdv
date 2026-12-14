// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// refreshOnly is a stage-2 plan whose refresh found the provisioner's
// Deployment changed on the server (its resource version and status move with
// every rollout and readiness change), while the configuration needs no
// change: OpenTofu plans nothing for it.
const refreshOnly = `{
  "format_version": "1.2",
  "resource_drift": [
    {"address": "kubernetes_deployment_v1.local_path", "mode": "managed", "type": "kubernetes_deployment_v1", "name": "local_path",
     "change": {"actions": ["update"], "before": {"metadata": [{"resource_version": "1001"}]}, "after": {"metadata": [{"resource_version": "1042"}]}}}
  ],
  "resource_changes": [
    {"address": "kubernetes_deployment_v1.local_path", "mode": "managed", "type": "kubernetes_deployment_v1", "name": "local_path",
     "change": {"actions": ["no-op"]}}
  ]
}`

// A refreshed difference that the configuration does not revert is not
// drift: a change of a configured attribute would be planned back.
func TestRefreshWithoutARevertIsNotDrift(t *testing.T) {
	p, err := planner.Build(header(), planner.Environment{}, &planner.Sources{Tofu: map[string][]byte{"stage2": []byte(refreshOnly)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Drift) != 0 {
		t.Errorf("drift %v, want none: nothing is reverted", p.Drift)
	}
	if len(p.Infrastructure.Changes) != 0 {
		t.Errorf("changes %v, want none", p.Infrastructure.Changes)
	}
}

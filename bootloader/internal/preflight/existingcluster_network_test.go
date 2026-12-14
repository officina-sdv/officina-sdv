// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
)

// Before stage 1 an existing cluster has no container network (stage 1
// installs Cilium), so its nodes are NotReady with the kubelet's "container
// runtime network not ready". The preflight counts such a node as one of the
// three nodes while Cilium is not installed.
func TestExistingClusterAcceptsNodesWaitingForTheContainerNetwork(t *testing.T) {
	_, rep := existingClusterLab(t, "kind-fresh")
	requireVerdict(t, rep, preflight.NameExistingCluster, preflight.Pass)
	if rep.ExitCode() != 0 {
		t.Errorf("exit %d blockers %+v, want 0", rep.ExitCode(), rep.ApplyBlockers)
	}
}

// Once Cilium is installed, a node whose container network is still not
// ready is a broken network, and a node NotReady for another reason is
// never accepted.
func TestExistingClusterRefusesNodesNotReadyOtherwise(t *testing.T) {
	for fixture, reason := range map[string]string{
		"kind-network-down":    "0 Ready nodes",
		"kind-not-ready-other": "2 Ready nodes",
	} {
		t.Run(fixture, func(t *testing.T) {
			_, rep := existingClusterLab(t, fixture)
			requireVerdict(t, rep, preflight.NameExistingCluster, preflight.Fail, reason)
			if rep.ExitCode() != 3 {
				t.Errorf("exit %d, want 3", rep.ExitCode())
			}
		})
	}
}

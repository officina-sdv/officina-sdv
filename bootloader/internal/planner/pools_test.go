// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

func labServers(extra ...planner.PoolServer) []planner.PoolServer {
	return append([]planner.PoolServer{
		{Hostname: "node1", Pool: "platform", ControlPlane: true},
		{Hostname: "node2", Pool: "platform", ControlPlane: true},
		{Hostname: "node3", Pool: "platform", ControlPlane: true},
	}, extra...)
}

func poolNode(name, pool string) planner.Node {
	n := planner.Node{Name: name, Labels: map[string]string{planner.PoolLabel: pool}}
	if pool != "platform" {
		n.Taints = []planner.Taint{{Key: planner.PoolLabel, Value: pool, Effect: "NoSchedule"}}
	}
	return n
}

func labNodes(extra ...planner.Node) []planner.Node {
	return append([]planner.Node{poolNode("node1", "platform"), poolNode("node2", "platform"), poolNode("node3", "platform")}, extra...)
}

func pools(t *testing.T, in planner.PoolInput) ([]planner.InfraChange, []planner.Blocker) {
	t.Helper()
	changes, blockers, err := planner.Pools(in)
	if err != nil {
		t.Fatalf("pools: %v", err)
	}
	return changes, blockers
}

// A new server joins with its pool's label and taint.
func TestPoolsJoinANewServer(t *testing.T) {
	changes, blockers := pools(t, planner.PoolInput{
		Servers: labServers(planner.PoolServer{Hostname: "node4", Pool: "rt-hil"}), Nodes: labNodes(), RegistryReachable: true,
	})
	if len(blockers) != 0 || len(changes) != 1 {
		t.Fatalf("changes %v, blockers %v; want one join", changes, blockers)
	}
	c := changes[0]
	if c.Stage != "stage1" || c.Resource != "node/node4" || c.Action != planner.ActionCreate ||
		!strings.Contains(c.Reason, "label officina-sdv.github.io/pool=rt-hil") ||
		!strings.Contains(c.Reason, "taint officina-sdv.github.io/pool=rt-hil:NoSchedule") {
		t.Errorf("join %+v", c)
	}
}

// A pool change is two changes on that node, label and taint together.
func TestPoolsMoveANode(t *testing.T) {
	changes, _ := pools(t, planner.PoolInput{
		Servers: labServers(planner.PoolServer{Hostname: "node4", Pool: "sim"}), Nodes: labNodes(poolNode("node4", "rt-hil")), RegistryReachable: true,
	})
	want := []planner.InfraChange{
		{Stage: "stage1", Resource: "node/node4/label/" + planner.PoolLabel, Action: planner.ActionUpdate, Reason: "pool sim: " + planner.PoolLabel + "=sim"},
		{Stage: "stage1", Resource: "node/node4/taint/" + planner.PoolLabel, Action: planner.ActionUpdate, Reason: "pool sim: " + planner.PoolLabel + "=sim:NoSchedule"},
	}
	if len(changes) != 2 || changes[0] != want[0] || changes[1] != want[1] {
		t.Errorf("changes\n got %v\nwant %v", changes, want)
	}

	// Into the platform pool: the label changes and the taint goes.
	changes, _ = pools(t, planner.PoolInput{
		Servers: labServers(planner.PoolServer{Hostname: "node4", Pool: "platform"}), Nodes: labNodes(poolNode("node4", "rt-hil")),
	})
	if len(changes) != 2 || changes[1].Action != planner.ActionDelete || changes[1].Resource != "node/node4/taint/"+planner.PoolLabel {
		t.Errorf("move to platform: %v", changes)
	}
}

// A lab that matches its pools plans nothing; the registry is then not
// needed.
func TestPoolsUnchanged(t *testing.T) {
	changes, blockers := pools(t, planner.PoolInput{
		Servers: labServers(planner.PoolServer{Hostname: "node4", Pool: "rt-hil"}), Nodes: labNodes(poolNode("node4", "rt-hil")),
	})
	if len(changes) != 0 || len(blockers) != 0 {
		t.Errorf("changes %v, blockers %v", changes, blockers)
	}
}

// An unknown pool is refused with the valid names.
func TestPoolsRefuseAnUnknownPool(t *testing.T) {
	_, _, err := planner.Pools(planner.PoolInput{Servers: labServers(planner.PoolServer{Hostname: "node4", Pool: "gpu"}), Nodes: labNodes()})
	if !errors.Is(err, planner.ErrUnknownPool) {
		t.Fatalf("err %v, want ErrUnknownPool", err)
	}
	for _, p := range planner.PoolNames {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("error %q does not list %s", err, p)
		}
	}
}

// A removal drains the node first, then removes it.
func TestPoolsRemoveANode(t *testing.T) {
	changes, _ := pools(t, planner.PoolInput{Servers: labServers(), Nodes: labNodes(poolNode("node4", "rt-hil"))})
	if len(changes) != 2 {
		t.Fatalf("changes %v, want drain and removal", changes)
	}
	if changes[0].Resource != "node/node4/drain" || changes[0].Action != planner.ActionUpdate ||
		changes[1].Resource != "node/node4" || changes[1].Action != planner.ActionDelete {
		t.Errorf("removal %v: want the drain first", changes)
	}
}

// The lab never goes below three servers, nor below three control-plane
// servers.
func TestPoolsKeepThreeServers(t *testing.T) {
	two := labServers()[:2]
	if _, _, err := planner.Pools(planner.PoolInput{Servers: two, Nodes: labNodes()}); !errors.Is(err, planner.ErrTooFewServers) {
		t.Errorf("two servers: err %v", err)
	}
	cp := labServers(planner.PoolServer{Hostname: "node4", Pool: "platform"})
	cp[2].ControlPlane = false
	if _, _, err := planner.Pools(planner.PoolInput{Servers: cp, Nodes: labNodes()}); !errors.Is(err, planner.ErrTooFewServers) {
		t.Errorf("two control-plane servers: err %v", err)
	}
}

// Adding a node needs the lab registry, from which it pulls every image.
func TestPoolsJoinNeedsTheRegistry(t *testing.T) {
	_, blockers := pools(t, planner.PoolInput{
		Servers: labServers(planner.PoolServer{Hostname: "node4", Pool: "rt-hil"}), Nodes: labNodes(), RegistryReachable: false,
	})
	if len(blockers) != 1 || blockers[0].Name != planner.BlockerRegistryUnreachable || !strings.Contains(blockers[0].Reason, "node4") {
		t.Errorf("blockers %v", blockers)
	}
	// A move needs no registry.
	_, blockers = pools(t, planner.PoolInput{
		Servers: labServers(planner.PoolServer{Hostname: "node4", Pool: "sim"}), Nodes: labNodes(poolNode("node4", "rt-hil")),
	})
	if len(blockers) != 0 {
		t.Errorf("move blocked: %v", blockers)
	}
}

// Without a cluster (a first installation) every server joins with the
// installation itself: nothing is planned here.
func TestPoolsWithoutACluster(t *testing.T) {
	changes, blockers := pools(t, planner.PoolInput{Servers: labServers(planner.PoolServer{Hostname: "node4", Pool: "rt-hil"})})
	if len(changes) != 0 || len(blockers) != 0 {
		t.Errorf("changes %v, blockers %v", changes, blockers)
	}
}

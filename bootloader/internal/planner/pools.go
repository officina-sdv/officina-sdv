// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// PoolLabel is the label and taint key of the node pools.
const PoolLabel = "officina-sdv.github.io/pool"

// PlatformPool carries no taint.
const PlatformPool = "platform"

// PoolNames are the node pools.
var PoolNames = []string{"platform", "storage", "build", "rbe", "vecu", "sim", "rt-hil", "ai"}

// MinServers is the smallest lab, and the number of control-plane servers.
const MinServers = 3

// BlockerRegistryUnreachable stops the join of a server while the lab
// registry, from which it pulls every image, does not answer.
const BlockerRegistryUnreachable = "pools.registry-unreachable"

// Errors of the pool plan.
var (
	ErrUnknownPool   = errors.New("unknown node pool")
	ErrTooFewServers = errors.New("too few servers")
)

// PoolServer is a server of the configuration.
type PoolServer struct {
	Hostname     string
	Pool         string
	ControlPlane bool
}

// Taint is a node taint.
type Taint struct {
	Key, Value, Effect string
}

// Node is a node of the cluster.
type Node struct {
	Name   string
	Labels map[string]string
	Taints []Taint
}

// PoolInput is what the pool plan compares.
type PoolInput struct {
	Servers []PoolServer
	// Nodes are the cluster's nodes; none on a lab without a cluster.
	Nodes []Node
	// RegistryReachable reports whether the lab registry answers.
	RegistryReachable bool
}

// PoolTaint returns the taint of a pool ("" for the platform pool).
func PoolTaint(pool string) string {
	if pool == PlatformPool {
		return ""
	}
	return PoolLabel + "=" + pool + ":NoSchedule"
}

func nodePoolTaint(n Node) (Taint, bool) {
	for _, t := range n.Taints {
		if t.Key == PoolLabel {
			return t, true
		}
	}
	return Taint{}, false
}

// Pools plans the node pool changes of stage 1 on a lab with a cluster:
// the join of each new server with its pool's label and taint, a pool change
// as one label and one taint change, and the removal of a server that left
// the configuration as a drain followed by its removal. Unknown pools and
// labs below three servers, or below three control-plane servers, are
// refused. Without a cluster every server joins with the installation and
// nothing is planned here.
func Pools(in PoolInput) ([]InfraChange, []Blocker, error) {
	controlPlane := 0
	for _, s := range in.Servers {
		if !slices.Contains(PoolNames, s.Pool) {
			return nil, nil, fmt.Errorf("%w %q of server %s; valid pools: %s", ErrUnknownPool, s.Pool, s.Hostname, strings.Join(PoolNames, ", "))
		}
		if s.ControlPlane {
			controlPlane++
		}
	}
	if len(in.Servers) < MinServers || controlPlane < MinServers {
		return nil, nil, fmt.Errorf("%w: a lab keeps at least %d servers, %d of them in the control plane; the configuration has %d servers, %d in the control plane",
			ErrTooFewServers, MinServers, MinServers, len(in.Servers), controlPlane)
	}
	if len(in.Nodes) == 0 {
		return nil, nil, nil
	}
	nodes := map[string]Node{}
	for _, n := range in.Nodes {
		nodes[n.Name] = n
	}
	var changes []InfraChange
	var joins []string
	for _, s := range in.Servers {
		n, ok := nodes[s.Hostname]
		if !ok {
			reason := "join pool " + s.Pool + ": label " + PoolLabel + "=" + s.Pool
			if t := PoolTaint(s.Pool); t != "" {
				reason += ", taint " + t
			}
			changes = append(changes, InfraChange{Stage: AnsibleStages[0], Resource: "node/" + s.Hostname, Action: ActionCreate, Reason: reason})
			joins = append(joins, s.Hostname)
			continue
		}
		changes = append(changes, moveChanges(s, n)...)
	}
	var removed []string
	for name := range nodes {
		if !slices.ContainsFunc(in.Servers, func(s PoolServer) bool { return s.Hostname == name }) {
			removed = append(removed, name)
		}
	}
	sort.Strings(removed)
	for _, name := range removed {
		changes = append(changes,
			InfraChange{Stage: AnsibleStages[0], Resource: "node/" + name + "/drain", Action: ActionUpdate, Reason: "cordon and drain before the removal"},
			InfraChange{Stage: AnsibleStages[0], Resource: "node/" + name, Action: ActionDelete, Reason: "removed from the configuration"},
		)
	}
	var blockers []Blocker
	if len(joins) > 0 && !in.RegistryReachable {
		blockers = append(blockers, Blocker{Name: BlockerRegistryUnreachable,
			Reason: "the lab registry does not answer; " + strings.Join(joins, ", ") + " cannot pull its images and is not added"})
	}
	return changes, blockers, nil
}

// moveChanges returns the label and taint changes that put node n into the
// pool of server s.
func moveChanges(s PoolServer, n Node) []InfraChange {
	var out []InfraChange
	if n.Labels[PoolLabel] != s.Pool {
		out = append(out, InfraChange{Stage: AnsibleStages[0], Resource: "node/" + s.Hostname + "/label/" + PoolLabel,
			Action: ActionUpdate, Reason: "pool " + s.Pool + ": " + PoolLabel + "=" + s.Pool})
	}
	have, tainted := nodePoolTaint(n)
	want := PoolTaint(s.Pool)
	res := "node/" + s.Hostname + "/taint/" + PoolLabel
	switch {
	case want == "" && tainted:
		out = append(out, InfraChange{Stage: AnsibleStages[0], Resource: res, Action: ActionDelete, Reason: "pool " + s.Pool + ": no taint"})
	case want != "" && (!tainted || have.Value != s.Pool || have.Effect != "NoSchedule"):
		action := ActionUpdate
		if !tainted {
			action = ActionCreate
		}
		out = append(out, InfraChange{Stage: AnsibleStages[0], Resource: res, Action: action, Reason: "pool " + s.Pool + ": " + want})
	}
	return out
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// addFourthServer adds node4 in pool rt-hil to the lab configuration, with
// its known host, and registers the three installed nodes in the cluster.
func addFourthServer(t *testing.T, e *labEnv) {
	t.Helper()
	p := filepath.Join(e.root, "etc/officina/lab.yaml")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), "  - {hostname: node3, address: 192.0.2.13}\n",
		"  - {hostname: node3, address: 192.0.2.13}\n  - {hostname: node4, address: 192.0.2.14, pool: rt-hil}\n", 1))
	writeFile(t, p, data, 0o644)
	kh := filepath.Join(e.root, "etc/officina/known_hosts")
	hosts, err := os.ReadFile(kh)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(hosts), "\n")
	writeFile(t, kh, []byte(string(hosts)+strings.Replace(first, "192.0.2.11", "192.0.2.14", 1)+"\n"), 0o644)
	for i, n := range []string{"node1", "node2", "node3"} {
		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: n, Labels: map[string]string{planner.PoolLabel: "platform"}},
			Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: servers[i]}}}}
		if _, err := e.kube.CoreV1().Nodes().Create(context.Background(), node, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	e.kube.ClearActions()
}

// plan lists the join of a new server with its pool's label and taint.
func TestPlanListsANewServerOfAPool(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	addFourthServer(t, e)
	r := e.run("plan", "--operator", "jdoe", "--output", "json")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	p := planJSON(t, r)
	if !slices.ContainsFunc(p.Infrastructure.Changes, func(c planner.InfraChange) bool {
		return c.Resource == "node/node4" && c.Action == planner.ActionCreate && strings.Contains(c.Reason, "rt-hil:NoSchedule")
	}) {
		t.Errorf("changes %v lack the join of node4", p.Infrastructure.Changes)
	}
}

// Adding a server needs the lab registry: while it does not answer, plan
// lists an apply blocker and exits 3.
func TestPlanBlocksANewServerWithoutTheRegistry(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	addFourthServer(t, e)
	e.registryErr = errors.New("harbor.lab1.example.org: connection refused")
	r := e.run("plan", "--operator", "jdoe", "--output", "json")
	if r.code != exitEnvironment {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitEnvironment, r.stderr)
	}
	p := planJSON(t, r)
	if !slices.ContainsFunc(p.ApplyBlockers, func(b planner.Blocker) bool { return b.Name == planner.BlockerRegistryUnreachable }) {
		t.Errorf("blockers %v", p.ApplyBlockers)
	}
}

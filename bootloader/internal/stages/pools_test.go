// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

func clusterNode(name, pool, address string) *corev1.Node {
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{planner.PoolLabel: pool}},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: address}}},
	}
	if pool != "platform" {
		n.Spec.Taints = []corev1.Taint{{Key: planner.PoolLabel, Value: pool, Effect: corev1.TaintEffectNoSchedule}}
	}
	return n
}

func poolServers(extra ...planner.PoolServer) []planner.PoolServer {
	return append([]planner.PoolServer{
		{Hostname: "node1", Pool: "platform", ControlPlane: true},
		{Hostname: "node2", Pool: "platform", ControlPlane: true},
		{Hostname: "node3", Pool: "platform", ControlPlane: true},
	}, extra...)
}

type poolEnv struct {
	kube    *fake.Clientset
	ssh     *remotetest.Fake
	events  []string
	step    *stages.PoolStep
	evicted []string
}

func newPoolEnv(t *testing.T, servers []planner.PoolServer, objs ...runtime.Object) *poolEnv {
	t.Helper()
	objs = append(objs, clusterNode("node1", "platform", "192.0.2.11"), clusterNode("node2", "platform", "192.0.2.12"), clusterNode("node3", "platform", "192.0.2.13"))
	e := &poolEnv{kube: fake.NewClientset(objs...), ssh: &remotetest.Fake{}}
	e.kube.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		name := a.(k8stesting.CreateAction).GetObject().(metav1.Object).GetName()
		e.events = append(e.events, "evict "+name)
		e.evicted = append(e.evicted, name)
		return true, nil, e.kube.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), a.GetNamespace(), name)
	})
	e.kube.PrependReactor("update", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		n := a.(k8stesting.UpdateAction).GetObject().(*corev1.Node)
		if n.Spec.Unschedulable {
			e.events = append(e.events, "cordon "+n.Name)
		}
		return false, nil, nil
	})
	e.kube.PrependReactor("delete", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		e.events = append(e.events, "delete "+a.(k8stesting.DeleteAction).GetName())
		return false, nil, nil
	})
	e.step = &stages.PoolStep{Servers: servers, Kube: e.kube, Transport: e.ssh, DrainTimeout: time.Second, PollInterval: time.Millisecond}
	return e
}

func (e *poolEnv) node(t *testing.T, name string) *corev1.Node {
	t.Helper()
	n, err := e.kube.CoreV1().Nodes().Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A pool change relabels and retaints the node, label and taint together.
func TestPoolStepMovesANode(t *testing.T) {
	e := newPoolEnv(t, poolServers(planner.PoolServer{Hostname: "node4", Pool: "sim"}), clusterNode("node4", "rt-hil", "192.0.2.14"))
	changes, err := e.step.Changes(context.Background())
	if err != nil || len(changes) != 2 {
		t.Fatalf("changes %v, err %v", changes, err)
	}
	if err := e.step.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := e.node(t, "node4")
	if n.Labels[planner.PoolLabel] != "sim" || len(n.Spec.Taints) != 1 ||
		n.Spec.Taints[0] != (corev1.Taint{Key: planner.PoolLabel, Value: "sim", Effect: corev1.TaintEffectNoSchedule}) {
		t.Errorf("node4 labels %v taints %v", n.Labels, n.Spec.Taints)
	}
	if changes, _ := e.step.Changes(context.Background()); len(changes) != 0 {
		t.Errorf("after the move: %v", changes)
	}
	if len(e.ssh.Calls()) != 0 {
		t.Errorf("a move touched a server: %v", e.ssh.Calls())
	}
}

// A node into the platform pool keeps its other taints and loses the pool's.
func TestPoolStepMovesANodeToPlatform(t *testing.T) {
	n4 := clusterNode("node4", "rt-hil", "192.0.2.14")
	n4.Spec.Taints = append(n4.Spec.Taints, corev1.Taint{Key: "example.org/other", Effect: corev1.TaintEffectNoExecute})
	e := newPoolEnv(t, poolServers(planner.PoolServer{Hostname: "node4", Pool: "platform"}), n4)
	if err := e.step.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := e.node(t, "node4")
	if n.Labels[planner.PoolLabel] != "platform" || len(n.Spec.Taints) != 1 || n.Spec.Taints[0].Key != "example.org/other" {
		t.Errorf("node4 labels %v taints %v", n.Labels, n.Spec.Taints)
	}
}

// A removed server is cordoned and drained (DaemonSet pods stay), then
// removed from the cluster, then its RKE2 is stopped.
func TestPoolStepRemovesANodeAfterDraining(t *testing.T) {
	ds := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium-x",
		OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "cilium", APIVersion: appsv1.SchemeGroupVersion.String()}}},
		Spec: corev1.PodSpec{NodeName: "node4"}}
	work := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "sim", Name: "worker"}, Spec: corev1.PodSpec{NodeName: "node4"}}
	other := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "sim", Name: "elsewhere"}, Spec: corev1.PodSpec{NodeName: "node1"}}
	e := newPoolEnv(t, poolServers(), clusterNode("node4", "rt-hil", "192.0.2.14"), ds, work, other)
	if err := e.step.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"cordon node4", "evict worker", "delete node4"}
	if !slices.Equal(e.events, want) {
		t.Errorf("events %v, want %v", e.events, want)
	}
	calls := e.ssh.Calls()
	if len(calls) != 1 || calls[0].Host != "192.0.2.14" || !strings.Contains(calls[0].Cmd, "rke2-agent") {
		t.Errorf("server calls %v, want RKE2 stopped on node4", calls)
	}
}

// A drain that does not finish in time stops before the node is removed.
func TestPoolStepDrainTimeout(t *testing.T) {
	work := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "sim", Name: "stuck"}, Spec: corev1.PodSpec{NodeName: "node4"}}
	e := newPoolEnv(t, poolServers(), clusterNode("node4", "rt-hil", "192.0.2.14"), work)
	e.kube.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		return true, nil, nil // accepted, but the pod never goes
	})
	err := e.step.Apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "node4") {
		t.Fatalf("err %v, want a drain timeout naming node4", err)
	}
	if slices.Contains(e.events, "delete node4") || len(e.ssh.Calls()) != 0 {
		t.Errorf("node removed after a failed drain: %v %v", e.events, e.ssh.Calls())
	}
}

// Stage 1 admits the pool changes through the run's plan before it makes
// any change, and applies them after the playbook.
func TestStage1AdmitsPoolChanges(t *testing.T) {
	e := newPoolEnv(t, poolServers(planner.PoolServer{Hostname: "node4", Pool: "sim"}), clusterNode("node4", "rt-hil", "192.0.2.14"))
	ans := &recordingAnsible{}
	s := &stages.Stage1{Config: labConfig(), Ansible: ans, Pools: e.step}
	reg, _ := stages.NewRegistry(s)
	_, err := reg.Run(context.Background(), planWith())
	var uc *stages.UnplannedChangeError
	if !errors.As(err, &uc) || !strings.Contains(uc.Resource, "node4") {
		t.Fatalf("err %v, want the unplanned pool change", err)
	}
	if len(ans.runs) != 0 || e.node(t, "node4").Labels[planner.PoolLabel] != "rt-hil" {
		t.Errorf("changes made before the refusal: runs %v", ans.runs)
	}
}

// recordingAnsible finds no change in check mode and records its runs.
type recordingAnsible struct{ runs []string }

func (r *recordingAnsible) Check(context.Context, string) ([]byte, error) {
	return []byte(`{"plays": [], "stats": {}}`), nil
}

func (r *recordingAnsible) Run(_ context.Context, limit string) error {
	r.runs = append(r.runs, limit)
	return nil
}

// Servers outside the control plane join as RKE2 agents: the inventory puts
// them in the group agents, with their pool.
func TestInventoryPutsWorkersInAgents(t *testing.T) {
	cfg := labConfig()
	cfg.Servers = append(cfg.Servers, config.Server{Hostname: "s4", Address: "192.0.2.4", Pool: "rt-hil"})
	data, err := stages.Inventory(cfg, "k", "h", "c")
	if err != nil {
		t.Fatal(err)
	}
	var inv struct {
		All struct {
			Children map[string]struct {
				Hosts map[string]map[string]any `json:"hosts"`
			} `json:"children"`
		} `json:"all"`
	}
	if err := yaml.Unmarshal(data, &inv); err != nil {
		t.Fatal(err)
	}
	children := inv.All.Children
	if len(children["servers"].Hosts) != 3 || len(children["agents"].Hosts) != 1 || children["agents"].Hosts["s4"]["officina_pool"] != "rt-hil" {
		t.Errorf("inventory groups %v", children)
	}
}

// Stage 1 joins the agents after the control-plane servers.
func TestStage1JoinsAgentsAfterTheServers(t *testing.T) {
	ans := &stage1Ansible{check: []byte(`{"plays": [], "stats": {}}`)}
	s1, _, _ := newStage1(t, ans, readyCluster(3, 3))
	s1.Config.Servers = append(s1.Config.Servers, config.Server{Hostname: "s4", Address: "192.0.2.4", Pool: "rt-hil"})
	if err := s1.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatal(err)
	}
	first := s1.Config.Servers[0].Hostname
	if want := []string{first, "servers:!" + first, "agents"}; !slices.Equal(ans.limits, want) {
		t.Errorf("ansible runs %v, want %v", ans.limits, want)
	}
}

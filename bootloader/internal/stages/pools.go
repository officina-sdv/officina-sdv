// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// Drain defaults.
const (
	defaultDrainTimeout = 15 * time.Minute
	defaultDrainPoll    = 5 * time.Second
	// stopAgent stops RKE2 on a removed server; its data stays until the
	// server is reset.
	stopAgent = "sudo systemctl disable --now rke2-agent.service"
)

// PoolServers returns the servers of the configuration for the pool plan.
func PoolServers(cfg *config.Config) []planner.PoolServer {
	out := make([]planner.PoolServer, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		out = append(out, planner.PoolServer{Hostname: s.Hostname, Pool: s.Pool, ControlPlane: s.ControlPlane})
	}
	return out
}

// PoolStep moves nodes between pools and removes the nodes of servers that
// left the configuration. New servers join through the stage-1 playbook
// with their pool's label and taint.
type PoolStep struct {
	Servers []planner.PoolServer
	// Kube is the cluster; nil on a lab without one.
	Kube kubernetes.Interface
	// Transport stops RKE2 on a removed server.
	Transport    remote.Transport
	DrainTimeout time.Duration
	PollInterval time.Duration
}

// ClusterNodes returns the nodes of the cluster for the pool plan.
func ClusterNodes(ctx context.Context, kube kubernetes.Interface) ([]planner.Node, error) {
	list, err := kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	out := make([]planner.Node, 0, len(list.Items))
	for _, n := range list.Items {
		pn := planner.Node{Name: n.Name, Labels: n.Labels}
		for _, t := range n.Spec.Taints {
			pn.Taints = append(pn.Taints, planner.Taint{Key: t.Key, Value: t.Value, Effect: string(t.Effect)})
		}
		out = append(out, pn)
	}
	return out, nil
}

// Changes returns the pool changes the step would make now.
func (p *PoolStep) Changes(ctx context.Context) ([]planner.InfraChange, error) {
	if p == nil || p.Kube == nil {
		return nil, nil
	}
	nodes, err := ClusterNodes(ctx, p.Kube)
	if err != nil {
		return nil, err
	}
	changes, _, err := planner.Pools(planner.PoolInput{Servers: p.Servers, Nodes: nodes, RegistryReachable: true})
	return changes, err
}

// Apply relabels and retaints moved nodes and drains and removes the nodes
// of removed servers.
func (p *PoolStep) Apply(ctx context.Context) error {
	changes, err := p.Changes(ctx)
	if err != nil {
		return err
	}
	moved := map[string]bool{}
	var removed []string
	for _, c := range changes {
		rest, _ := strings.CutPrefix(c.Resource, "node/")
		name, sub, _ := strings.Cut(rest, "/")
		switch {
		case c.Action == planner.ActionDelete && sub == "":
			removed = append(removed, name)
		case strings.HasPrefix(sub, "label/") || strings.HasPrefix(sub, "taint/"):
			moved[name] = true
		}
	}
	for _, s := range p.Servers {
		if moved[s.Hostname] {
			if err := p.move(ctx, s); err != nil {
				return err
			}
		}
	}
	for _, name := range removed {
		if err := p.remove(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

// move sets the node's pool label and replaces its pool taint; other labels
// and taints stay.
func (p *PoolStep) move(ctx context.Context, s planner.PoolServer) error {
	nodes := p.Kube.CoreV1().Nodes()
	n, err := nodes.Get(ctx, s.Hostname, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if n.Labels == nil {
		n.Labels = map[string]string{}
	}
	n.Labels[planner.PoolLabel] = s.Pool
	var taints []corev1.Taint
	for _, t := range n.Spec.Taints {
		if t.Key != planner.PoolLabel {
			taints = append(taints, t)
		}
	}
	if s.Pool != planner.PlatformPool {
		taints = append(taints, corev1.Taint{Key: planner.PoolLabel, Value: s.Pool, Effect: corev1.TaintEffectNoSchedule})
	}
	n.Spec.Taints = taints
	if _, err := nodes.Update(ctx, n, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("move node %s to pool %s: %w", s.Hostname, s.Pool, err)
	}
	return nil
}

// evictable reports whether a drain evicts the pod: DaemonSet and static
// pods stay with their node.
func evictable(pod corev1.Pod) bool {
	for _, o := range pod.OwnerReferences {
		if o.Kind == "DaemonSet" || o.Kind == "Node" {
			return false
		}
	}
	return pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed
}

// remove cordons and drains the node within the drain timeout, removes it
// from the cluster and stops RKE2 on the server. A drain that does not
// finish stops before the node is removed.
func (p *PoolStep) remove(ctx context.Context, name string) error {
	nodes := p.Kube.CoreV1().Nodes()
	n, err := nodes.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	address := ""
	for _, a := range n.Status.Addresses {
		if a.Type == corev1.NodeInternalIP {
			address = a.Address
		}
	}
	if !n.Spec.Unschedulable {
		n.Spec.Unschedulable = true
		if _, err := nodes.Update(ctx, n, metav1.UpdateOptions{}); err != nil {
			return fmt.Errorf("cordon node %s: %w", name, err)
		}
	}
	if err := p.drain(ctx, name); err != nil {
		return err
	}
	if err := nodes.Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("remove node %s: %w", name, err)
	}
	if address == "" || p.Transport == nil {
		return fmt.Errorf("node %s removed, but RKE2 could not be stopped on it: no address", name)
	}
	res, err := p.Transport.Run(ctx, address, stopAgent, nil)
	if err != nil {
		return fmt.Errorf("stop RKE2 on %s: %w", name, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("stop RKE2 on %s: exit %d", name, res.ExitCode)
	}
	return nil
}

func (p *PoolStep) podsOn(ctx context.Context, name string) ([]corev1.Pod, error) {
	list, err := p.Kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: "spec.nodeName=" + name})
	if err != nil {
		return nil, err
	}
	var out []corev1.Pod
	for _, pod := range list.Items {
		if pod.Spec.NodeName == name && evictable(pod) {
			out = append(out, pod)
		}
	}
	return out, nil
}

// drain evicts every evictable pod of the node, respecting disruption
// budgets, and waits until they are gone.
func (p *PoolStep) drain(ctx context.Context, name string) error {
	timeout, interval := p.DrainTimeout, p.PollInterval
	if timeout == 0 {
		timeout = defaultDrainTimeout
	}
	if interval == 0 {
		interval = defaultDrainPoll
	}
	pods, err := p.podsOn(ctx, name)
	if err != nil {
		return err
	}
	for _, pod := range pods {
		ev := &policyv1.Eviction{ObjectMeta: metav1.ObjectMeta{Namespace: pod.Namespace, Name: pod.Name}}
		if err := p.Kube.PolicyV1().Evictions(pod.Namespace).Evict(ctx, ev); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsTooManyRequests(err) {
			return fmt.Errorf("drain node %s: evict %s/%s: %w", name, pod.Namespace, pod.Name, err)
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		left, err := p.podsOn(ctx, name)
		if err != nil {
			return err
		}
		if len(left) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("drain node %s: %d pod(s) still running after %s, first %s/%s; the node is cordoned and not removed",
				name, len(left), timeout, left[0].Namespace, left[0].Name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
		// Pods that a disruption budget kept are asked again.
		for _, pod := range left {
			ev := &policyv1.Eviction{ObjectMeta: metav1.ObjectMeta{Namespace: pod.Namespace, Name: pod.Name}}
			_ = p.Kube.PolicyV1().Evictions(pod.Namespace).Evict(ctx, ev)
		}
	}
}

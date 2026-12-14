// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// NameExistingCluster is the preflight result of a lab on an existing
// cluster, which replaces the node checks.
const NameExistingCluster = "preflight.existing-cluster"

// Facts of the existing cluster that the platform stages rely on.
const (
	existingClusterNodes = 3
	// CollectorAddress is the audit collector's fixed ClusterIP, which
	// the service range must hold.
	CollectorAddress = "10.43.0.250"
	// kindStorageClass and kindStorageNamespace are kind's default
	// storage, which stage 2 replaces with the locked one.
	kindStorageClass     = "standard"
	kindStorageNamespace = "local-path-storage"
	// installedByLabel marks the objects the deployer installed.
	installedByLabel    = "officina-sdv.github.io/installed-by"
	installedByDeployer = "officina-bootloader"
	authConfigArg       = "--authentication-config="
	serviceRangeArg     = "--service-cluster-ip-range="
	// ciliumDaemonSet is stage 1's container network; networkNotReady is
	// the kubelet's Ready message while a node has no container network.
	ciliumDaemonSet = "cilium"
	networkNotReady = "container runtime network not ready"
)

// checkExistingCluster reads the existing cluster through its API only.
func checkExistingCluster(ctx context.Context, kube kubernetes.Interface, minor string) *check {
	c := newCheck(NameExistingCluster)
	if kube == nil {
		c.fail("", "the existing cluster cannot be reached")
		return c
	}
	nodes, err := kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		c.fail("", "nodes cannot be listed: "+err.Error())
		return c
	}
	dss, dsErr := kube.AppsV1().DaemonSets("").List(ctx, metav1.ListOptions{})
	network := false
	if dsErr == nil {
		for _, ds := range dss.Items {
			network = network || (ds.Namespace == "kube-system" && ds.Name == ciliumDaemonSet)
		}
	}
	ready := 0
	var versions []string
	for _, n := range nodes.Items {
		for _, cond := range n.Status.Conditions {
			// Before stage 1 installs Cilium, a node is NotReady only
			// because its container network is not ready; it counts.
			waiting := !network && strings.Contains(cond.Message, networkNotReady)
			if cond.Type == corev1.NodeReady && (cond.Status == corev1.ConditionTrue || waiting) {
				ready++
			}
		}
		v := n.Status.NodeInfo.KubeletVersion
		versions = append(versions, n.Name+"="+v)
		if minor != "" && !strings.HasPrefix(strings.TrimPrefix(v, "v"), minor+".") {
			c.fail(n.Name, fmt.Sprintf("Kubernetes %s, the locked minor version is %s", v, minor))
		}
	}
	if ready != existingClusterNodes {
		c.fail("", fmt.Sprintf("%d Ready nodes, %d are required (one control plane and two workers)", ready, existingClusterNodes))
	}
	c.details["nodes"] = versions

	if dsErr != nil {
		c.fail("", "DaemonSets cannot be listed: "+dsErr.Error())
	} else {
		for _, ds := range dss.Items {
			switch {
			case strings.HasPrefix(ds.Name, "kindnet"):
				c.fail("", "container network kindnet is installed; create the cluster without a default container network")
			case ds.Name == "kube-proxy":
				c.fail("", "kube-proxy is installed; create the cluster without kube-proxy")
			}
		}
	}

	if _, err := kube.StorageV1().StorageClasses().Get(ctx, kindStorageClass, metav1.GetOptions{}); err == nil {
		c.fail("", "StorageClass "+kindStorageClass+" of kind is left; delete it so that stage 2 installs the locked local-path-provisioner")
	} else if !apierrors.IsNotFound(err) {
		c.fail("", "StorageClass "+kindStorageClass+" cannot be read: "+err.Error())
	}
	// Stage 2 installs the locked provisioner in a namespace of the same
	// name, with the deployer's label; only kind's own is refused.
	if ns, err := kube.CoreV1().Namespaces().Get(ctx, kindStorageNamespace, metav1.GetOptions{}); err == nil {
		if ns.Labels[installedByLabel] != installedByDeployer {
			c.fail("", "namespace "+kindStorageNamespace+" of kind is left; delete it")
		}
	} else if !apierrors.IsNotFound(err) {
		c.fail("", "namespace "+kindStorageNamespace+" cannot be read: "+err.Error())
	}

	pods, err := kube.CoreV1().Pods("kube-system").List(ctx, metav1.ListOptions{LabelSelector: "component=kube-apiserver"})
	if err != nil || len(pods.Items) == 0 {
		c.fail("", "the API server's static pod cannot be read")
		return c
	}
	var args []string
	for _, ctr := range pods.Items[0].Spec.Containers {
		args = append(append(args, ctr.Command...), ctr.Args...)
	}
	auth, serviceRange := "", ""
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, authConfigArg); ok {
			auth = v
		}
		if v, ok := strings.CutPrefix(a, serviceRangeArg); ok {
			serviceRange = v
		}
	}
	if auth == "" {
		c.fail("", "the API server has no authentication configuration (--authentication-config)")
	}
	collector := netip.MustParseAddr(CollectorAddress)
	if p, err := netip.ParsePrefix(serviceRange); err != nil || !p.Contains(collector) {
		c.fail("", fmt.Sprintf("service range %q does not hold the audit collector's address %s; use 10.43.0.0/16", serviceRange, CollectorAddress))
	}
	c.details["serviceRange"] = serviceRange
	return c
}

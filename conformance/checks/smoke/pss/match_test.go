// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package pss

import (
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func ptr[T any](v T) *T { return &v }

// restrictedSpec is a pod spec that meets the restricted profile.
func restrictedSpec() corev1.PodSpec {
	return corev1.PodSpec{
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot:   ptr(true),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Containers: []corev1.Container{{
			Name:  "main",
			Image: "harbor.lab1.example.org/officina-mirror/app@sha256:" + strings.Repeat("a", 64),
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: ptr(false),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
		}},
	}
}

// privilegedSpec is a pod spec that violates restricted (host network,
// privileged container, hostPath volume).
func privilegedSpec() corev1.PodSpec {
	return corev1.PodSpec{
		HostNetwork: true,
		Containers: []corev1.Container{{
			Name:            "main",
			Image:           "docker.io/example/agent@sha256:" + strings.Repeat("b", 64),
			SecurityContext: &corev1.SecurityContext{Privileged: ptr(true)},
		}},
		Volumes: []corev1.Volume{{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib"}}}},
	}
}

// helmInstallSpec is the pod spec that helm-controller v0.17.9 gives the
// helm-install job of a chart that is not a bootstrap chart.
func helmInstallSpec() corev1.PodSpec {
	return corev1.PodSpec{
		RestartPolicy:      corev1.RestartPolicyOnFailure,
		ServiceAccountName: "helm-rke2-runtimeclasses",
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot:   ptr(true),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Containers: []corev1.Container{{
			Name:  "helm",
			Image: "docker.io/rancher/klipper-helm@sha256:" + strings.Repeat("c", 64),
			Args:  []string{"install"},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: ptr(false),
				ReadOnlyRootFilesystem:   ptr(true),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: "klipper-helm", MountPath: "/home/klipper-helm/.helm"},
				{Name: "klipper-cache", MountPath: "/home/klipper-helm/.cache"},
				{Name: "tmp", MountPath: "/tmp"},
			},
		}},
		Volumes: []corev1.Volume{
			{Name: "klipper-helm", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}}},
			{Name: "klipper-cache", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}}},
			{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}}},
		},
	}
}

func pod(name, node string, spec corev1.PodSpec, owner ...metav1.OwnerReference) corev1.Pod {
	spec.NodeName = node
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kube-system", OwnerReferences: owner},
		Spec:       spec,
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func owner(kind, name string) metav1.OwnerReference {
	return metav1.OwnerReference{APIVersion: "apps/v1", Kind: kind, Name: name, Controller: ptr(true)}
}

func component(name, ownerKind, match, nodes string, names ...string) Component {
	c := Component{Name: name, OwnerKind: ownerKind, Names: names, Match: match, Nodes: nodes}
	if nodes == PlacementShared {
		c.Successor = "platform"
	}
	return c
}

func componentResult(t *testing.T, r NamespaceResult, name string) ComponentResult {
	t.Helper()
	for _, c := range r.Components {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no result for component %s in %+v", name, r)
	return ComponentResult{}
}

func TestDaemonSetPodDeclaredNodeLevel(t *testing.T) {
	r := MatchNamespace(Input{
		Namespace:  "kube-system",
		Components: []Component{component("cilium", "DaemonSet", "exact", PlacementNodeLevel, "cilium")},
		Pods:       []corev1.Pod{pod("cilium-x7k2p", "node1", privilegedSpec(), owner("DaemonSet", "cilium"))},
	})
	if !r.Passed() {
		t.Fatalf("problems: %v", r.Problems)
	}
	c := componentResult(t, r, "cilium")
	if !reflect.DeepEqual(c.Pods, []string{"cilium-x7k2p"}) || len(c.PodsNotDaemonSet) != 0 {
		t.Errorf("cilium result = %+v", c)
	}
	if len(r.UndeclaredPods) != 0 {
		t.Errorf("undeclared pods = %+v, want none", r.UndeclaredPods)
	}
}

func TestDeploymentPodDeclaredNodeLevelFails(t *testing.T) {
	r := MatchNamespace(Input{
		Namespace:   "kube-system",
		Components:  []Component{component("agent", "DaemonSet", "exact", PlacementNodeLevel, "agent")},
		Pods:        []corev1.Pod{pod("agent-5d9c7b-abcde", "node1", privilegedSpec(), owner("ReplicaSet", "agent-5d9c7b"))},
		ReplicaSets: map[string]string{"agent-5d9c7b": "agent"},
	})
	if r.Passed() {
		t.Fatal("a Deployment pod of a node-level component passed")
	}
	if c := componentResult(t, r, "agent"); !reflect.DeepEqual(c.PodsNotDaemonSet, []string{"agent-5d9c7b-abcde"}) {
		t.Errorf("podsNotDaemonSet = %v", c.PodsNotDaemonSet)
	}
}

func TestNodeLevelOutsideKubeSystemIsInvalid(t *testing.T) {
	r := MatchNamespace(Input{
		Namespace:  "rook-ceph",
		Components: []Component{component("agent", "DaemonSet", "exact", PlacementNodeLevel, "agent")},
	})
	if r.Passed() {
		t.Fatal("a node-level placement outside kube-system passed")
	}
}

func TestStaticMirrorPodMatchesThroughNodeOwner(t *testing.T) {
	cp := component("rke2-control-plane", "StaticPod", "exact", PlacementShared, "etcd", "kube-apiserver")
	cp.Successor = "control-plane"
	r := MatchNamespace(Input{
		Namespace:  "kube-system",
		Components: []Component{cp},
		Pods: []corev1.Pod{
			pod("etcd-node1", "node1", privilegedSpec(), metav1.OwnerReference{APIVersion: "v1", Kind: "Node", Name: "node1", Controller: ptr(true)}),
			pod("kube-apiserver-node2", "node2", privilegedSpec(), metav1.OwnerReference{APIVersion: "v1", Kind: "Node", Name: "node2", Controller: ptr(true)}),
		},
	})
	if !r.Passed() {
		t.Fatalf("problems: %v", r.Problems)
	}
	if c := componentResult(t, r, "rke2-control-plane"); len(c.Pods) != 2 {
		t.Errorf("control-plane pods = %v, want both static pods", c.Pods)
	}
}

func TestStaticPodWithoutNodeSuffixDoesNotMatch(t *testing.T) {
	cp := component("rke2-control-plane", "StaticPod", "exact", PlacementShared, "etcd")
	r := MatchNamespace(Input{
		Namespace:  "kube-system",
		Components: []Component{cp},
		Pods: []corev1.Pod{
			pod("etcd-extra-node1", "node1", privilegedSpec(), metav1.OwnerReference{APIVersion: "v1", Kind: "Node", Name: "node1", Controller: ptr(true)}),
		},
	})
	if r.Passed() {
		t.Fatal("a static pod named etcd-extra matched the exact name etcd")
	}
}

func TestBareHelperPodMatchesByPrefix(t *testing.T) {
	helper := component("local-path-helper", "BarePod", "prefix", PlacementShared, "helper-pod-")
	helper.Successor = "storage"
	r := MatchNamespace(Input{
		Namespace:  "local-path-storage",
		Components: []Component{helper},
		Pods:       []corev1.Pod{pod("helper-pod-create-pvc-1234", "node3", privilegedSpec())},
	})
	if !r.Passed() {
		t.Fatalf("problems: %v", r.Problems)
	}
	if c := componentResult(t, r, "local-path-helper"); !reflect.DeepEqual(c.Pods, []string{"helper-pod-create-pvc-1234"}) {
		t.Errorf("helper pods = %v", c.Pods)
	}
}

func TestUndeclaredPodViolatingRestrictedFails(t *testing.T) {
	r := MatchNamespace(Input{
		Namespace:   "kube-system",
		Components:  []Component{component("cilium", "DaemonSet", "exact", PlacementNodeLevel, "cilium")},
		Pods:        []corev1.Pod{pod("rogue-6f7d8-zzzzz", "node1", privilegedSpec(), owner("ReplicaSet", "rogue-6f7d8"))},
		ReplicaSets: map[string]string{"rogue-6f7d8": "rogue"},
	})
	if r.Passed() {
		t.Fatal("an undeclared privileged pod passed")
	}
	if len(r.UndeclaredPods) != 1 || r.UndeclaredPods[0].Pod != "rogue-6f7d8-zzzzz" || len(r.UndeclaredPods[0].RestrictedViolations) == 0 {
		t.Errorf("undeclared pods = %+v, want rogue with its violations", r.UndeclaredPods)
	}
}

func TestUndeclaredRestrictedPodPasses(t *testing.T) {
	r := MatchNamespace(Input{
		Namespace:   "kube-system",
		Components:  []Component{component("cilium", "DaemonSet", "exact", PlacementNodeLevel, "cilium")},
		Pods:        []corev1.Pod{pod("coredns-7c8f9-qwert", "node2", restrictedSpec(), owner("ReplicaSet", "coredns-7c8f9"))},
		ReplicaSets: map[string]string{"coredns-7c8f9": "coredns"},
	})
	if !r.Passed() {
		t.Fatalf("problems: %v", r.Problems)
	}
	if len(r.UndeclaredPods) != 1 || len(r.UndeclaredPods[0].RestrictedViolations) != 0 {
		t.Errorf("undeclared pods = %+v, want coredns without violations", r.UndeclaredPods)
	}
}

func TestHelmInstallJobPodPasses(t *testing.T) {
	p := pod("helm-install-rke2-runtimeclasses-x9z8y", "node1", helmInstallSpec(),
		metav1.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: "helm-install-rke2-runtimeclasses", Controller: ptr(true)})
	p.Status.Phase = corev1.PodSucceeded
	r := MatchNamespace(Input{
		Namespace:  "kube-system",
		Components: []Component{component("cilium", "DaemonSet", "exact", PlacementNodeLevel, "cilium")},
		Pods:       []corev1.Pod{p},
	})
	if !r.Passed() {
		t.Fatalf("the completed helm-install pod failed: %v %+v", r.Problems, r.UndeclaredPods)
	}
}

func TestHelmInstallJobPodWithHostNetworkFails(t *testing.T) {
	spec := helmInstallSpec()
	spec.HostNetwork = true
	p := pod("helm-install-rke2-runtimeclasses-x9z8y", "node1", spec,
		metav1.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: "helm-install-rke2-runtimeclasses", Controller: ptr(true)})
	p.Status.Phase = corev1.PodSucceeded
	r := MatchNamespace(Input{
		Namespace:  "kube-system",
		Components: []Component{component("cilium", "DaemonSet", "exact", PlacementNodeLevel, "cilium")},
		Pods:       []corev1.Pod{p},
	})
	if r.Passed() {
		t.Fatal("the helm-install pod with host network passed")
	}
}

func TestDedicatedPodOutsideItsPoolFails(t *testing.T) {
	c := Component{Name: "storage-agent", OwnerKind: "Deployment", Names: []string{"storage-agent"}, Match: "exact", Nodes: PlacementDedicated, NodePool: "storage"}
	r := MatchNamespace(Input{
		Namespace:   "rook-ceph",
		Components:  []Component{c},
		Pods:        []corev1.Pod{pod("storage-agent-1a2b3-aaaaa", "node2", privilegedSpec(), owner("ReplicaSet", "storage-agent-1a2b3"))},
		ReplicaSets: map[string]string{"storage-agent-1a2b3": "storage-agent"},
		NodePools:   map[string]string{"node1": "storage", "node2": "platform"},
	})
	if r.Passed() {
		t.Fatal("a dedicated pod outside its pool passed")
	}
	if got := componentResult(t, r, "storage-agent").PodsOutsidePool; !reflect.DeepEqual(got, []string{"storage-agent-1a2b3-aaaaa"}) {
		t.Errorf("podsOutsidePool = %v", got)
	}
}

func TestPlacementRules(t *testing.T) {
	cases := []struct {
		name string
		c    Component
	}{
		{"shared without successor", Component{Name: "a", OwnerKind: "Deployment", Names: []string{"a"}, Match: "exact", Nodes: PlacementShared}},
		{"dedicated without pool", Component{Name: "b", OwnerKind: "Deployment", Names: []string{"b"}, Match: "exact", Nodes: PlacementDedicated}},
		{"node-level for a Deployment", Component{Name: "c", OwnerKind: "Deployment", Names: []string{"c"}, Match: "exact", Nodes: PlacementNodeLevel}},
		{"no placement", Component{Name: "d", OwnerKind: "Deployment", Names: []string{"d"}, Match: "exact"}},
	}
	for _, tc := range cases {
		r := MatchNamespace(Input{Namespace: "kube-system", Components: []Component{tc.c}})
		if r.Passed() {
			t.Errorf("%s: passed", tc.name)
		}
	}
}

func TestParseDryRunWarnings(t *testing.T) {
	got := ParseDryRunWarnings([]string{
		`existing pods in namespace "kube-system" violate the new PodSecurity enforce level "restricted:latest"`,
		`cilium-x7k2p (and 2 other pods): host namespaces, privileged, hostPath volumes "bpf-maps"`,
		`etcd-node1: host namespaces, hostPath volumes "etcd-data"`,
	})
	want := []DryRunWarning{
		{Pod: "cilium-x7k2p", OtherPods: 2, Violations: []string{"host namespaces", "privileged", `hostPath volumes "bpf-maps"`}},
		{Pod: "etcd-node1", Violations: []string{"host namespaces", `hostPath volumes "etcd-data"`}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseDryRunWarnings =\n%+v\nwant\n%+v", got, want)
	}
}

func TestDryRunWarningOfUndeclaredPodFails(t *testing.T) {
	r := MatchNamespace(Input{
		Namespace:      "kube-system",
		Components:     []Component{component("cilium", "DaemonSet", "exact", PlacementNodeLevel, "cilium")},
		Pods:           []corev1.Pod{pod("cilium-x7k2p", "node1", privilegedSpec(), owner("DaemonSet", "cilium"))},
		DryRunWarnings: []string{`cilium-x7k2p: host namespaces`, `stray-pod: privileged`},
	})
	if r.Passed() {
		t.Fatal("a dry-run warning naming a pod of no declared component passed")
	}
	if !reflect.DeepEqual(r.DryRunWarnings, []string{`cilium-x7k2p: host namespaces`, `stray-pod: privileged`}) {
		t.Errorf("dryRunWarnings = %v", r.DryRunWarnings)
	}
}

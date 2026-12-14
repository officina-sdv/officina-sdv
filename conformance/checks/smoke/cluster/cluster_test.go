// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

type testSource struct {
	*KubeSource
	members []EtcdMember
}

func (t testSource) EtcdMembers(context.Context) ([]EtcdMember, error) { return t.members, nil }

func node(name string, ready bool) *corev1.Node {
	s := corev1.ConditionFalse
	if ready {
		s = corev1.ConditionTrue
	}
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: s}}}}
}

func readyPod(name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kube-system"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
	}
}

func jobPod(name string, phase corev1.PodPhase) *corev1.Pod {
	yes := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kube-system", OwnerReferences: []metav1.OwnerReference{{Kind: "Job", Name: "helm-install-rke2-runtimeclasses", Controller: &yes}}},
		Status:     corev1.PodStatus{Phase: phase},
	}
}

func adminCRB(name string, subjects ...rbacv1.Subject) *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"}, Subjects: subjects}
}

func sa(ns, name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name}
}

func healthyMembers() []EtcdMember {
	return []EtcdMember{{"https://192.0.2.11:2379", true}, {"https://192.0.2.12:2379", true}, {"https://192.0.2.13:2379", true}}
}

func goodObjects() []runtime.Object {
	return []runtime.Object{
		node("node1", true), node("node2", true), node("node3", true),
		readyPod("coredns-abc"), jobPod("helm-install-rke2-runtimeclasses-x", corev1.PodSucceeded),
		adminCRB("helm-kube-system-rke2-runtimeclasses", sa("kube-system", "helm-rke2-runtimeclasses")),
		adminCRB("cluster-admin", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "system:masters"}),
		labkittest.Object("helm.cattle.io/v1", "HelmChart", "kube-system", "rke2-runtimeclasses", nil),
	}
}

func evaluate(t *testing.T, members []EtcdMember, objs ...runtime.Object) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), testSource{&KubeSource{Kube: labkittest.Kube(objs...)}, members})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestHealthyClusterPasses(t *testing.T) {
	rep := evaluate(t, healthyMembers(), goodObjects()...)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	subs := rep.Details["clusterAdminSubjects"].([]AdminSubject)
	if len(subs) != 1 || subs[0].Subject != "kube-system/helm-rke2-runtimeclasses" {
		t.Errorf("clusterAdminSubjects = %v", subs)
	}
}

func TestClusterFailures(t *testing.T) {
	cases := map[string]struct {
		members []EtcdMember
		extra   []runtime.Object
		drop    int // index of goodObjects to drop, -1 for none
		want    string
	}{
		"two nodes ready": {healthyMembers(), []runtime.Object{}, 2, "nodes Ready"},
		"unhealthy etcd":  {[]EtcdMember{{"a", true}, {"b", true}, {"c", false}}, nil, -1, "etcd member c"},
		"pod not ready":   {healthyMembers(), []runtime.Object{jobPod("x", corev1.PodFailed), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "metrics", Namespace: "kube-system"}, Status: corev1.PodStatus{Phase: corev1.PodPending}}}, -1, "metrics is not Ready"},
		"failed job pod":  {healthyMembers(), []runtime.Object{jobPod("y", corev1.PodFailed)}, -1, "want Succeeded"},
		"extra admin sa":  {healthyMembers(), []runtime.Object{adminCRB("extra", sa("argocd", "argocd-server"))}, -1, "cluster-admin"},
		"allowed sa elsewhere": {healthyMembers(), []runtime.Object{&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "rb", Namespace: "default"},
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
			Subjects:   []rbacv1.Subject{sa("kube-system", "helm-rke2-runtimeclasses")},
		}}, -1, "cluster-admin"},
		"extra helm chart":  {healthyMembers(), []runtime.Object{labkittest.Object("helm.cattle.io/v1", "HelmChart", "kube-system", "rke2-coredns", nil)}, -1, "HelmCharts"},
		"helm chart config": {healthyMembers(), []runtime.Object{labkittest.Object("helm.cattle.io/v1", "HelmChartConfig", "kube-system", "rke2-cilium", nil)}, -1, "HelmChartConfigs"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var objs []runtime.Object
			for i, o := range goodObjects() {
				if i != c.drop {
					objs = append(objs, o)
				}
			}
			if c.drop == 2 {
				objs = append(objs, node("node3", false))
			}
			rep := evaluate(t, c.members, append(objs, c.extra...)...)
			if rep.Verdict != checks.Fail {
				t.Fatalf("verdict %s, want fail", rep.Verdict)
			}
			if !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("observations %v do not mention %q", rep.Observations, c.want)
			}
		})
	}
}

func TestParseEndpointHealth(t *testing.T) {
	got, err := ParseEndpointHealth([]byte(`[{"endpoint":"https://b:2379","health":true,"took":"1ms"},{"endpoint":"https://a:2379","health":false,"error":"timeout"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Endpoint != "https://a:2379" || got[0].Healthy || !got[1].Healthy {
		t.Errorf("ParseEndpointHealth = %+v", got)
	}
	if _, err := ParseEndpointHealth([]byte("not json")); err == nil {
		t.Error("ParseEndpointHealth accepted invalid output")
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	res := checks.Execute(context.Background(), Check, &checks.Env{})
	if res.Verdict != checks.Error {
		t.Errorf("verdict on an empty lab = %s, want error", res.Verdict)
	}
	var ue *checks.UnreachableError
	if _, err := newSource(&checks.Env{}); !errors.As(err, &ue) {
		t.Errorf("newSource without a kubeconfig: %v, want unreachable", err)
	}
}

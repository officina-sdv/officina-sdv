// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"errors"
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

// kindSource is a kind cluster: it has no etcd members to probe from a
// server and no HelmChart API, so either read fails the test.
type kindSource struct {
	*KubeSource
	t *testing.T
}

func (k kindSource) EtcdMembers(context.Context) ([]EtcdMember, error) {
	k.t.Error("etcd members read on an existing cluster")
	return nil, errors.New("no etcd member reachable")
}

func (k kindSource) HelmCharts(context.Context) ([]string, error) {
	k.t.Error("HelmCharts read on an existing cluster")
	return nil, errors.New("no HelmChart API")
}

func (k kindSource) HelmChartConfigs(context.Context) ([]string, error) {
	k.t.Error("HelmChartConfigs read on an existing cluster")
	return nil, errors.New("no HelmChart API")
}

func rbacv1Group(name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: name}
}

func kindLab() checks.Lab {
	return checks.Lab{Name: "lab0", Profile: "small", Target: checks.TargetKind}
}

func kindObjects() []runtime.Object {
	return []runtime.Object{
		node("officina-lab0-control-plane", true), node("officina-lab0-worker", true), node("officina-lab0-worker2", true),
		readyPod("coredns-abc"),
		// kind's own administrator binding: not the lab's to judge.
		adminCRB("kubeadm:cluster-admins", rbacv1Group("kubeadm:cluster-admins")),
	}
}

func evaluateKind(t *testing.T, objs ...runtime.Object) checks.Report {
	t.Helper()
	rep, err := EvaluateLab(context.Background(), kindSource{&KubeSource{Kube: labkittest.Kube(objs...)}, t}, kindLab())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestExistingClusterPartsAreNotApplicable(t *testing.T) {
	rep := evaluateKind(t, kindObjects()...)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	want := []checks.NotApplicablePart{
		{Part: "etcd", Reason: checks.ReasonExistingCluster},
		{Part: "helmCharts", Reason: checks.ReasonExistingCluster},
		{Part: "clusterAdminSubjects", Reason: checks.ReasonExistingCluster},
	}
	if !reflect.DeepEqual(rep.Details["notApplicable"], want) {
		t.Errorf("notApplicable %v, want %v", rep.Details["notApplicable"], want)
	}
}

// The parts that apply still decide the verdict.
func TestExistingClusterRemainingPartsDecide(t *testing.T) {
	objs := kindObjects()
	objs[2] = node("officina-lab0-worker2", false)
	if rep := evaluateKind(t, objs...); rep.Verdict != checks.Fail {
		t.Errorf("verdict %s with a node not Ready, want fail", rep.Verdict)
	}
	notReady := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "coredns-def", Namespace: "kube-system"}, Status: corev1.PodStatus{Phase: corev1.PodPending}}
	if rep := evaluateKind(t, append(kindObjects(), notReady)...); rep.Verdict != checks.Fail {
		t.Errorf("verdict %s with a kube-system pod not Ready, want fail", rep.Verdict)
	}
}

// On servers nothing changes: every part applies.
func TestServersKeepEveryPart(t *testing.T) {
	rep, err := EvaluateLab(context.Background(), testSource{&KubeSource{Kube: labkittest.Kube(goodObjects()...)}, healthyMembers()},
		checks.Lab{Name: "lab1", Profile: "small", Target: checks.TargetServers})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if _, ok := rep.Details["notApplicable"]; ok {
		t.Errorf("notApplicable on servers: %v", rep.Details["notApplicable"])
	}
}

// The smoke suite reads the lab's profile and target from the ConfigMap that
// stage 2 writes.
func TestLabProfileFromTheConfigMap(t *testing.T) {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "officina-gateway", Name: "lab-profile"},
		Data: map[string]string{"profile": "small", "target": "kind"}}
	profile, target, ok, err := labkit.ReadLabProfile(context.Background(), labkittest.Kube(cm))
	if err != nil || !ok || profile != "small" || target != "kind" {
		t.Errorf("lab profile %q %q %v %v", profile, target, ok, err)
	}
	_, _, ok, err = labkit.ReadLabProfile(context.Background(), labkittest.Kube())
	if err != nil || ok {
		t.Errorf("without the ConfigMap: ok %v err %v, want not found", ok, err)
	}
}

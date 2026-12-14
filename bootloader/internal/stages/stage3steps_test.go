// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authentication/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

var fast = stages.Poller{Timeout: 200 * time.Millisecond, Interval: time.Millisecond}

func TestWaitPodRunning(t *testing.T) {
	ctx := context.Background()
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "openbao-0", Namespace: "openbao"}, Status: corev1.PodStatus{Phase: corev1.PodPending}}
	kube := fake.NewClientset(pod)
	if err := stages.WaitPodRunning(ctx, kube, "openbao", "openbao-0", fast); err == nil || !strings.Contains(err.Error(), "Pending") {
		t.Errorf("pending pod: %v", err)
	}
	pod.Status.Phase = corev1.PodRunning
	if _, err := kube.CoreV1().Pods("openbao").UpdateStatus(ctx, pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := stages.WaitPodRunning(ctx, kube, "openbao", "openbao-0", fast); err != nil {
		t.Errorf("running pod: %v", err)
	}
}

func TestResetOpenBaoStorage(t *testing.T) {
	ctx := context.Background()
	var pvcs []runtime.Object
	for _, n := range []string{"data-openbao-0", "data-openbao-1", "data-openbao-2", "audit-openbao-0"} {
		pvcs = append(pvcs, &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: n, Namespace: "openbao"}})
	}
	kube := fake.NewClientset(pvcs...)
	var scales []int32
	kube.PrependReactor("update", "statefulsets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "scale" {
			return false, nil, nil
		}
		s := a.(k8stesting.UpdateAction).GetObject().(*autoscalingv1.Scale)
		scales = append(scales, s.Spec.Replicas)
		return true, s, nil
	})
	if err := stages.ResetOpenBaoStorage(ctx, kube, fast); err != nil {
		t.Fatal(err)
	}
	if len(scales) != 2 || scales[0] != 0 || scales[1] != 3 {
		t.Errorf("scales %v", scales)
	}
	left, _ := kube.CoreV1().PersistentVolumeClaims("openbao").List(ctx, metav1.ListOptions{})
	if len(left.Items) != 1 || left.Items[0].Name != "audit-openbao-0" {
		t.Errorf("claims left %v; the audit volume must stay", left.Items)
	}
}

func TestDeployerTokenAndLogin(t *testing.T) {
	var login map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/kubernetes/login" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&login)
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "bootloader-token"}})
	}))
	defer srv.Close()
	kube := fake.NewClientset(&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "officina-bootloader", Namespace: "officina-system"}})
	kube.PrependReactor("create", "serviceaccounts", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "token" {
			return false, nil, nil
		}
		tr := a.(k8stesting.CreateAction).GetObject().(*authv1.TokenRequest)
		if tr.Spec.ExpirationSeconds == nil || *tr.Spec.ExpirationSeconds > 3600 {
			t.Errorf("token lifetime %v", tr.Spec.ExpirationSeconds)
		}
		tr.Status.Token = "sa-jwt"
		return true, tr, nil
	})
	tok, err := stages.DeployerToken(context.Background(), kube, openbao.NewClient(srv.URL, srv.Client()))
	if err != nil || tok != "bootloader-token" {
		t.Fatalf("token %q %v", tok, err)
	}
	if login["role"] != "officina-bootloader" || login["jwt"] != "sa-jwt" {
		t.Errorf("login %v", login)
	}
}

func TestWaitWorkloadsReady(t *testing.T) {
	ctx := context.Background()
	three := int32(3)
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "openbao"}}
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "openbao", Namespace: "openbao"}, Spec: appsv1.StatefulSetSpec{Replicas: &three}, Status: appsv1.StatefulSetStatus{ReadyReplicas: 2}}
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "ui", Namespace: "openbao"}, Status: appsv1.DeploymentStatus{ReadyReplicas: 1}}
	kube := fake.NewClientset(ns, sts, dep)
	err := stages.WaitWorkloadsReady(ctx, kube, []string{"openbao", "absent"}, fast)
	if err == nil || !strings.Contains(err.Error(), "openbao/openbao") {
		t.Errorf("not ready: %v", err)
	}
	sts.Status.ReadyReplicas = 3
	if _, err := kube.AppsV1().StatefulSets("openbao").UpdateStatus(ctx, sts, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := stages.WaitWorkloadsReady(ctx, kube, []string{"openbao", "absent"}, fast); err != nil {
		t.Errorf("ready: %v", err)
	}
}

func TestStage3Helpers(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset()
	if _, err := stages.HarborAdminPassword(ctx, kube); err == nil {
		t.Error("a missing Secret passed")
	}
	if _, err := stages.EnsureHarborSecrets(ctx, kube, discardLog()); err != nil {
		t.Fatal(err)
	}
	pw, err := stages.HarborAdminPassword(ctx, kube)
	if err != nil || len(pw) != 64 {
		t.Errorf("admin password: %d characters, %v", len(pw), err)
	}
	if k, err := stages.SigningKeyPublished(ctx, kube); k != "" || err != nil {
		t.Errorf("no key: %q %v", k, err)
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: openbao.SigningKeyConfigMap, Namespace: "officina-system"}, Data: map[string]string{openbao.SigningKeyField: "PEM"}}
	if _, err := kube.CoreV1().ConfigMaps("officina-system").Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if k, _ := stages.SigningKeyPublished(ctx, kube); k != "PEM" {
		t.Errorf("published key %q", k)
	}
	v, err := stages.KeycloakDBValues()
	if err != nil || len(v["keycloak_a"]) != 32 || v["keycloak_a"] == v["keycloak_b"] {
		t.Errorf("keycloak values %v", err)
	}
	cert, _ := testCA(t, "Lab CA")
	if c, err := stages.LabHTTPClient(cert); err != nil || c.Transport == nil {
		t.Errorf("lab client: %v", err)
	}
	if _, err := stages.LabHTTPClient([]byte("x")); err == nil {
		t.Error("a non-PEM CA passed")
	}
	c, err := stages.OpenBaoPodClient(&rest.Config{Host: "https://192.0.2.1:6443"}, "openbao-0")
	if err != nil || c == nil {
		t.Errorf("pod client: %v", err)
	}
}

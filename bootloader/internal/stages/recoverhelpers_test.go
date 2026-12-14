// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

func TestWriteUnsealKeyOver(t *testing.T) {
	f := (&remotetest.Fake{}).On("192.0.2.11", "unseal.key", remote.Result{})
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := stages.WriteUnsealKeyOver(context.Background(), f, "192.0.2.11", key); err != nil {
		t.Fatal(err)
	}
	calls := f.Calls()
	if len(calls) != 1 || !bytes.Equal(calls[0].Stdin, key) || strings.Contains(calls[0].Cmd, string(key)) {
		t.Fatalf("calls %+v: the key must travel on standard input only", calls)
	}
	if !strings.Contains(calls[0].Cmd, "0377") || !strings.Contains(calls[0].Cmd, "chown 100:100") {
		t.Errorf("command %q does not restrict the file to the secret store's user", calls[0].Cmd)
	}
	f2 := (&remotetest.Fake{}).On("192.0.2.11", "unseal.key", remote.Result{ExitCode: 1})
	if err := stages.WriteUnsealKeyOver(context.Background(), f2, "192.0.2.11", key); err == nil {
		t.Error("a failed write was accepted")
	}
}

func openbaoPod(name, node string, ready bool) *corev1.Pod {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: stages.OpenBaoNamespace,
			Labels: map[string]string{"app.kubernetes.io/name": "openbao", "component": "server"}},
		Spec:   corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: status}}},
	}
}

func TestOpenBaoRestartAndReadiness(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset(openbaoPod("openbao-0", "node1", true), openbaoPod("openbao-1", "node2", false))
	if err := stages.RestartOpenBaoOn(ctx, kube, "node1"); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.CoreV1().Pods(stages.OpenBaoNamespace).Get(ctx, "openbao-0", metav1.GetOptions{}); err == nil {
		t.Error("the pod on node1 was not deleted")
	}
	if err := stages.RestartOpenBaoOn(ctx, kube, "node3"); err == nil {
		t.Error("a node without a pod was accepted")
	}
	p := stages.Poller{Timeout: 50 * time.Millisecond, Interval: 10 * time.Millisecond}
	if _, err := stages.OpenBaoUnsealedOn(ctx, kube, "node2", p); err == nil {
		t.Error("a pod that never got ready was reported unsealed")
	}
	if _, err := kube.CoreV1().Pods(stages.OpenBaoNamespace).Create(ctx, openbaoPod("openbao-0", "node1", true), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := stages.OpenBaoUnsealedOn(ctx, kube, "node1", p); err != nil || !ok {
		t.Errorf("ready pod: %v %v", ok, err)
	}
}

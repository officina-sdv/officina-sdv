// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package inventory_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/inventory"
)

// A pod that has terminated (a completed hook Job of an earlier sync, a
// failed pod) runs nothing: the running list holds only the others.
func TestTerminatedPodsAreNotRunning(t *testing.T) {
	pod := func(name string, phase corev1.PodPhase) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "officina-handshake", Name: name},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "harbor.lab/officina-mirror/app@sha256:" + strings.Repeat("a", 64)}}},
			Status:     corev1.PodStatus{Phase: phase},
		}
	}
	kube := fake.NewClientset(pod("guard-old", corev1.PodSucceeded), pod("failed", corev1.PodFailed),
		pod("observer", corev1.PodRunning), pod("starting", corev1.PodPending))
	got, err := inventory.ListRunning(context.Background(), kube)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range got {
		names = append(names, r.Pod)
	}
	if strings.Join(names, ",") != "observer,starting" {
		t.Errorf("running pods %v, want [observer starting]", names)
	}
}

// 2 000 pods in 20 namespaces are listed with their digests, resolved from
// the kubelet's image ID without any registry call, within the time budget.
func TestListRunningAtScale(t *testing.T) {
	var objs []runtime.Object
	for i := range 2000 {
		ns := fmt.Sprintf("ns-%02d", i%20)
		digest := fmt.Sprintf("sha256:%064x", i)
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("pod-%04d", i)},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "harbor.lab/officina-mirror/app:v1"}}},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "c", Image: "harbor.lab/officina-mirror/app:v1",
				ImageID: "docker-pullable://harbor.lab/officina-mirror/app@" + digest}}},
		})
	}
	kube := fake.NewClientset(objs...)
	start := time.Now()
	got, err := inventory.ListRunning(context.Background(), kube)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("listing took %v, budget 5s", d)
	}
	if len(got) != 2000 {
		t.Fatalf("%d containers, want 2000", len(got))
	}
	for _, r := range got {
		if !strings.HasPrefix(r.Digest, "sha256:") || !strings.HasSuffix(r.ImageID, r.Digest) {
			t.Errorf("container %s/%s digest %q from image ID %q", r.Namespace, r.Pod, r.Digest, r.ImageID)
			break
		}
	}
	if got[0].Namespace != "ns-00" || got[len(got)-1].Namespace != "ns-19" {
		t.Errorf("not sorted by namespace: %s ... %s", got[0].Namespace, got[len(got)-1].Namespace)
	}
}

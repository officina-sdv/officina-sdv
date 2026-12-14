// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package pools

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

const testImage = "harbor.lab1.example.org/officina-mirror/officina-conformance/sleeper@sha256:" +
	"1111111111111111111111111111111111111111111111111111111111111111"

func testLabEnv(t *testing.T) *checks.Env {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lab.yaml")
	if err := os.WriteFile(p, []byte("lab: {name: lab1, dnsZone: lab1.example.org}\nconformance: {enabled: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &checks.Env{Lab: checks.Lab{ConfigPath: p}}
}

// podSource is a lab source over a fake cluster whose scheduler places a
// tolerating pod on node4 and leaves the other Pending with an event.
func podSource(t *testing.T) (*LabSource, *labkit.Kube) {
	t.Helper()
	k := labkittest.Kube()
	cs := k.Core.(*fake.Clientset)
	cs.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		pod := a.(k8stesting.CreateAction).GetObject().(*corev1.Pod)
		tolerates := slices.ContainsFunc(pod.Spec.Tolerations, func(tl corev1.Toleration) bool { return tl.Key == PoolLabel })
		if tolerates {
			pod.Spec.NodeName = "node4"
			pod.Status.Phase = corev1.PodRunning
		} else {
			pod.Status.Phase = corev1.PodPending
			ev := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: pod.Namespace, Name: pod.Name + ".1"},
				InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: pod.Namespace, Name: pod.Name},
				Reason:         "FailedScheduling",
				Message:        "0/4 nodes are available: 1 node(s) had untolerated taint {officina-sdv.github.io/pool: rt-hil}"}
			if err := cs.Tracker().Add(ev); err != nil {
				return true, nil, err
			}
		}
		return false, nil, nil
	})
	return &LabSource{Lab: &confkit.Lab{Env: testLabEnv(t)}, Kube: k, Image: testImage, PodTimeout: time.Second, PodPoll: time.Millisecond}, k
}

func TestRunPodWithoutToleration(t *testing.T) {
	s, k := podSource(t)
	p, err := s.RunPod(context.Background(), "rt-hil", false)
	if err != nil {
		t.Fatal(err)
	}
	if p.Phase != "Pending" || !p.UntoleratedTaint {
		t.Errorf("pod %+v", p)
	}
	pods, _ := k.Core.CoreV1().Pods(PodNamespace).List(context.Background(), metav1.ListOptions{})
	if len(pods.Items) != 0 {
		t.Errorf("test pods left: %d", len(pods.Items))
	}
}

func TestRunPodWithToleration(t *testing.T) {
	s, k := podSource(t)
	var spec *corev1.Pod
	k.Core.(*fake.Clientset).PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		spec = a.(k8stesting.CreateAction).GetObject().(*corev1.Pod).DeepCopy()
		return false, nil, nil
	})
	p, err := s.RunPod(context.Background(), "rt-hil", true)
	if err != nil {
		t.Fatal(err)
	}
	if p.Phase != "Running" || p.Node != "node4" {
		t.Errorf("pod %+v", p)
	}
	c := spec.Spec.Containers[0]
	if c.Image != testImage || spec.Spec.NodeSelector[PoolLabel] != "rt-hil" || spec.Namespace != PodNamespace {
		t.Errorf("pod spec %+v", spec.Spec)
	}
	sc := c.SecurityContext
	if sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		t.Errorf("container not restricted: %+v", sc)
	}
}

// Without the locked test image the scenario says what it needs.
func TestRunPodWithoutTheTestImage(t *testing.T) {
	s, _ := podSource(t)
	s.Image = ""
	s.Lab.Env.RepoRoot = t.TempDir()
	if _, err := s.RunPod(context.Background(), "rt-hil", true); err == nil {
		t.Error("pods started without a test image")
	}
}

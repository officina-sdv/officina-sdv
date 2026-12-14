// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// On an existing cluster there are no servers to pre-pull on over SSH. The
// re-point then pre-pulls every mirror reference through Kubernetes, and
// only then applies the add-ons: no node pulls while its network agent
// restarts.
func TestRepointOnAnExistingClusterPrePullsThroughKubernetes(t *testing.T) {
	log := &eventLog{}
	a := &fakeApplier{log: log}
	var pulled []string
	o := stages.RepointOptions{AddonOptions: addonOptions(t, mirrorHost), Applier: a,
		PrePull: func(_ context.Context, refs []string) error {
			log.add("prepull")
			pulled = append(pulled, refs...)
			return nil
		}}
	if err := stages.RepointAddons(context.Background(), o); err != nil {
		t.Fatalf("re-point: %v", err)
	}
	want := lockedRefs(t, mirrorHost, "cilium-agent", "cilium-operator", "coredns-image", "metrics-server-image")
	slices.Sort(pulled)
	if !slices.Equal(pulled, want) {
		t.Errorf("pre-pulled %v, want %v", pulled, want)
	}
	pre, apply := slices.Index(log.events, "prepull"), slices.Index(log.events, "apply")
	if pre < 0 || apply < 0 || pre > apply {
		t.Errorf("events %v: the pre-pull must come before the first apply", log.events)
	}
}

// With neither servers nor a Kubernetes pre-pull the re-point refuses and
// applies nothing.
func TestRepointWithoutAPrePullRefuses(t *testing.T) {
	a := &fakeApplier{log: &eventLog{}}
	o := stages.RepointOptions{AddonOptions: addonOptions(t, mirrorHost), Applier: a}
	if err := stages.RepointAddons(context.Background(), o); err == nil || !strings.Contains(err.Error(), "pre-pull") {
		t.Fatalf("re-point: %v, want a refusal naming the pre-pull", err)
	}
	if len(a.applied) != 0 {
		t.Errorf("%d manifests applied without a pre-pull", len(a.applied))
	}
}

const prePullRunner = "harbor.example/officina-mirror/cilium/cilium@sha256:1111111111111111111111111111111111111111111111111111111111111111"

var prePullRefs = []string{
	prePullRunner,
	"harbor.example/officina-mirror/cilium/cilium-envoy@sha256:2222222222222222222222222222222222222222222222222222222222222222",
	"harbor.example/officina-mirror/coredns/coredns@sha256:3333333333333333333333333333333333333333333333333333333333333333",
}

// waitDaemonSet returns the pre-pull DaemonSet once it exists.
func waitDaemonSet(t *testing.T, kube *fake.Clientset) *appsv1.DaemonSet {
	t.Helper()
	for range 2000 {
		ds, err := kube.AppsV1().DaemonSets(stages.PrePullNamespace).Get(context.Background(), stages.PrePullDaemonSet, metav1.GetOptions{})
		if err == nil {
			return ds
		}
		time.Sleep(time.Millisecond)
	}
	t.Error("the pre-pull DaemonSet was never created")
	return nil
}

// The pre-pull DaemonSet in officina-system runs on every node, pulls every
// image by its mirror digest (the runner as its container, the others as
// image volumes, so no add-on process starts), satisfies the restricted
// Pod Security profile and requests resources; once every node has its pod
// ready, it is deleted.
func TestKubePrePullDaemonSet(t *testing.T) {
	kube := fake.NewClientset()
	got := make(chan *appsv1.DaemonSet, 1)
	go func() {
		ds := waitDaemonSet(t, kube)
		if ds == nil {
			got <- nil
			return
		}
		got <- ds.DeepCopy()
		ds.Status = appsv1.DaemonSetStatus{DesiredNumberScheduled: 3, NumberReady: 3, UpdatedNumberScheduled: 3, ObservedGeneration: ds.Generation}
		_, _ = kube.AppsV1().DaemonSets(stages.PrePullNamespace).UpdateStatus(context.Background(), ds, metav1.UpdateOptions{})
	}()
	p := stages.KubePrePull{Kube: kube, Runner: prePullRunner, Timeout: 2 * time.Second, Interval: time.Millisecond}
	if err := p.Run(context.Background(), prePullRefs); err != nil {
		t.Fatalf("pre-pull: %v", err)
	}
	ds := <-got
	if ds == nil {
		t.FailNow()
	}
	if _, err := kube.AppsV1().DaemonSets(stages.PrePullNamespace).Get(context.Background(), stages.PrePullDaemonSet, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("the pre-pull DaemonSet is left after success: %v", err)
	}
	if stages.PrePullNamespace != "officina-system" {
		t.Errorf("namespace %q", stages.PrePullNamespace)
	}
	spec := ds.Spec.Template.Spec
	if spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		t.Error("the service account token is mounted")
	}
	if !slices.ContainsFunc(spec.Tolerations, func(tol corev1.Toleration) bool { return tol.Operator == corev1.TolerationOpExists && tol.Key == "" }) {
		t.Errorf("tolerations %+v, want one that tolerates every taint", spec.Tolerations)
	}
	psc := spec.SecurityContext
	if psc == nil || psc.RunAsNonRoot == nil || !*psc.RunAsNonRoot || psc.SeccompProfile == nil || psc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Errorf("pod security context %+v", psc)
	}
	if len(spec.Containers) != 1 || len(spec.InitContainers) != 0 {
		t.Fatalf("containers %d, init containers %d, want one container", len(spec.Containers), len(spec.InitContainers))
	}
	c := spec.Containers[0]
	if c.Image != prePullRunner || c.ImagePullPolicy != corev1.PullIfNotPresent || !slices.Equal(c.Command, []string{"sleep", "infinity"}) {
		t.Errorf("container %s %s %v", c.Image, c.ImagePullPolicy, c.Command)
	}
	sc := c.SecurityContext
	if sc == nil || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem ||
		sc.Capabilities == nil || !slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) || (sc.Privileged != nil && *sc.Privileged) {
		t.Errorf("container security context %+v", sc)
	}
	if c.Resources.Requests.Cpu().IsZero() || c.Resources.Requests.Memory().IsZero() || c.Resources.Limits.Memory().IsZero() {
		t.Errorf("resources %+v, want CPU and memory requests and a memory limit", c.Resources)
	}
	var volumeRefs []string
	for _, v := range spec.Volumes {
		if v.Image == nil {
			t.Errorf("volume %s is not an image volume", v.Name)
			continue
		}
		if v.Image.PullPolicy != corev1.PullIfNotPresent {
			t.Errorf("volume %s pull policy %s", v.Name, v.Image.PullPolicy)
		}
		volumeRefs = append(volumeRefs, v.Image.Reference)
		if !slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == v.Name && m.ReadOnly }) {
			t.Errorf("image volume %s is not mounted read-only", v.Name)
		}
	}
	slices.Sort(volumeRefs)
	if want := prePullRefs[1:]; !slices.Equal(volumeRefs, want) {
		t.Errorf("image volumes %v, want %v (every reference but the runner)", volumeRefs, want)
	}
}

// When not every node has the images within the timeout, apply stops with a
// message that names the nodes and their pull errors, and the DaemonSet is
// deleted.
func TestKubePrePullTimesOut(t *testing.T) {
	kube := fake.NewClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: stages.PrePullDaemonSet + "-x1", Namespace: stages.PrePullNamespace,
			Labels: map[string]string{"app.kubernetes.io/name": stages.PrePullDaemonSet}},
		Spec: corev1.PodSpec{NodeName: "officina-lab0-worker"},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "wait",
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ErrImagePull", Message: "connection refused"}}}}},
	})
	go func() {
		ds := waitDaemonSet(t, kube)
		if ds == nil {
			return
		}
		ds.Status = appsv1.DaemonSetStatus{DesiredNumberScheduled: 3, NumberReady: 2, UpdatedNumberScheduled: 3, ObservedGeneration: ds.Generation}
		_, _ = kube.AppsV1().DaemonSets(stages.PrePullNamespace).UpdateStatus(context.Background(), ds, metav1.UpdateOptions{})
	}()
	p := stages.KubePrePull{Kube: kube, Runner: prePullRunner, Timeout: 100 * time.Millisecond, Interval: time.Millisecond}
	err := p.Run(context.Background(), prePullRefs)
	if err == nil {
		t.Fatal("pre-pull: no error while a node lacks the images")
	}
	for _, want := range []string{"pre-pull", "2 of 3", "officina-lab0-worker", "ErrImagePull"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if _, gerr := kube.AppsV1().DaemonSets(stages.PrePullNamespace).Get(context.Background(), stages.PrePullDaemonSet, metav1.GetOptions{}); !apierrors.IsNotFound(gerr) {
		t.Errorf("the pre-pull DaemonSet is left after the timeout: %v", gerr)
	}
}

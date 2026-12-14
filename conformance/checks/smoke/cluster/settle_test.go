// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"os"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

// TestMain lets the other tests decide on the first reading of the cluster.
func TestMain(m *testing.M) {
	settle.wait = 0
	os.Exit(m.Run())
}

// rollingSource answers with a kube-system pod that is not Ready yet for the
// first reads, as during an add-on's rollout, and Ready afterwards.
type rollingSource struct {
	kindSource
	notReadyReads int
	reads         int
}

func (s *rollingSource) Pods(ctx context.Context, ns string) ([]corev1.Pod, error) {
	s.reads++
	pods, err := s.kindSource.Pods(ctx, ns)
	if err != nil || s.reads > s.notReadyReads {
		return pods, err
	}
	starting := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "metrics-server-new", Namespace: "kube-system"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}}}
	return append(pods, starting), nil
}

func withSettle(t *testing.T, wait time.Duration) {
	t.Helper()
	saved := settle
	t.Cleanup(func() { settle = saved })
	settle.wait, settle.poll = wait, time.Millisecond
}

// A system pod that becomes Ready within the settling time passes: the check
// waits for the cluster to converge after the stages' last changes.
func TestClusterWaitsForSystemPodsToSettle(t *testing.T) {
	withSettle(t, 5*time.Second)
	src := &rollingSource{kindSource: kindSource{&KubeSource{Kube: labkittest.Kube(kindObjects()...)}, t}, notReadyReads: 2}
	rep, err := EvaluateLab(context.Background(), src, kindLab())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass || src.reads != 3 {
		t.Errorf("verdict %s after %d reads, want pass after 3: %v", rep.Verdict, src.reads, rep.Observations)
	}
}

// A pod that never becomes Ready still fails once the settling time is over.
func TestClusterFailsAPodThatNeverSettles(t *testing.T) {
	withSettle(t, 50*time.Millisecond)
	src := &rollingSource{kindSource: kindSource{&KubeSource{Kube: labkittest.Kube(kindObjects()...)}, t}, notReadyReads: 1 << 30}
	rep, err := EvaluateLab(context.Background(), src, kindLab())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || src.reads < 2 {
		t.Errorf("verdict %s after %d reads, want fail after waiting", rep.Verdict, src.reads)
	}
}

// A pod that is being deleted (the old pod of a rollout) is not judged.
func TestClusterIgnoresTerminatingPods(t *testing.T) {
	now := metav1.Now()
	old := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "metrics-server-old", Namespace: "kube-system", DeletionTimestamp: &now, Finalizers: []string{"test"}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}}}
	if rep := evaluateKind(t, append(kindObjects(), old)...); rep.Verdict != checks.Pass {
		t.Errorf("verdict %s with a terminating pod, want pass: %v", rep.Verdict, rep.Observations)
	}
}

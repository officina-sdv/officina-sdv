// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const (
	oldRevision = "openbao-5d8f7c6b9"
	newRevision = "openbao-7c9d8e5f4"
)

// storeReplica is one pod of the secret store's StatefulSet, started from
// the given revision of its pod template.
func storeReplica(ordinal int, revision string, ready bool) *corev1.Pod {
	p := openbaoPod(fmt.Sprintf("openbao-%d", ordinal), fmt.Sprintf("node%d", ordinal+1), ready)
	p.UID = types.UID(fmt.Sprintf("first-%d", ordinal))
	p.Labels["controller-revision-hash"] = revision
	return p
}

// secretStore is a fake cluster with the secret store's StatefulSet at
// newRevision and the given pods. Like the StatefulSet controller with the
// OnDelete strategy, it starts a deleted pod again from the current
// template and never replaces a pod on its own. replacementReady says
// whether a pod that was started again becomes ready.
type secretStore struct {
	kube             *fake.Clientset
	deleted          []string
	replacementReady bool
	// notReadyAtDelete records every other replica that was not ready when
	// a pod was deleted.
	notReadyAtDelete []string
}

func newSecretStore(t *testing.T, pods ...*corev1.Pod) *secretStore {
	t.Helper()
	three := int32(3)
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "openbao", Namespace: stages.OpenBaoNamespace},
		Spec: appsv1.StatefulSetSpec{Replicas: &three,
			UpdateStrategy: appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType}},
		Status: appsv1.StatefulSetStatus{CurrentRevision: oldRevision, UpdateRevision: newRevision, ReadyReplicas: 3},
	}
	objects := []runtime.Object{sts}
	for _, p := range pods {
		objects = append(objects, p)
	}
	s := &secretStore{kube: fake.NewClientset(objects...), replacementReady: true}
	tracker := s.kube.Tracker()
	gvr := corev1.SchemeGroupVersion.WithResource("pods")
	s.kube.PrependReactor("delete", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		name := action.(k8stesting.DeleteAction).GetName()
		list, err := tracker.List(gvr, corev1.SchemeGroupVersion.WithKind("Pod"), stages.OpenBaoNamespace)
		if err != nil {
			return true, nil, err
		}
		var ordinal int
		found := false
		for _, p := range list.(*corev1.PodList).Items {
			if p.Name == name {
				found = true
				_, _ = fmt.Sscanf(name, "openbao-%d", &ordinal)
				continue
			}
			if !podReady(p) {
				s.notReadyAtDelete = append(s.notReadyAtDelete, p.Name)
			}
		}
		if !found {
			return true, nil, apierrors.NewNotFound(gvr.GroupResource(), name)
		}
		s.deleted = append(s.deleted, name)
		again := storeReplica(ordinal, newRevision, s.replacementReady)
		again.UID = types.UID(fmt.Sprintf("second-%d", ordinal))
		if err := tracker.Delete(gvr, stages.OpenBaoNamespace, name); err != nil {
			return true, nil, err
		}
		return true, nil, tracker.Add(again)
	})
	return s
}

func podReady(p corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func (s *secretStore) revisions(t *testing.T) map[string]string {
	t.Helper()
	pods, err := s.kube.CoreV1().Pods(stages.OpenBaoNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, p := range pods.Items {
		out[p.Name] = p.Labels["controller-revision-hash"]
	}
	return out
}

// The secret store's StatefulSet replaces no pod on its own: a pod keeps the
// template it was started from until it is deleted. Stage 3 changes that
// template (the audit sidecar's signed reference after the first install,
// the lab CA certificate, any later change), and only the deployer may
// delete pods in that namespace, so it replaces each pod that still runs an
// earlier template: one at a time, the highest ordinal first, and the next
// only when the one before is ready again.
func TestStaleSecretStorePodsAreReplacedOneAtATime(t *testing.T) {
	s := newSecretStore(t, storeReplica(0, oldRevision, true), storeReplica(1, newRevision, true), storeReplica(2, oldRevision, true))
	replaced, err := stages.ReplaceStaleOpenBaoPods(context.Background(), s.kube, fast)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"openbao-2", "openbao-0"}; !slices.Equal(replaced, want) || !slices.Equal(s.deleted, want) {
		t.Errorf("replaced %v, deleted %v, want %v in this order", replaced, s.deleted, want)
	}
	if len(s.notReadyAtDelete) != 0 {
		t.Errorf("a pod was deleted while %v were not ready", s.notReadyAtDelete)
	}
	for name, rev := range s.revisions(t) {
		if rev != newRevision {
			t.Errorf("%s still runs the template %s", name, rev)
		}
	}
}

// Pods that run the current template are left alone, and so is a cluster
// without the secret store.
func TestCurrentSecretStorePodsAreNotReplaced(t *testing.T) {
	s := newSecretStore(t, storeReplica(0, newRevision, true), storeReplica(1, newRevision, true), storeReplica(2, newRevision, true))
	replaced, err := stages.ReplaceStaleOpenBaoPods(context.Background(), s.kube, fast)
	if err != nil || len(replaced) != 0 || len(s.deleted) != 0 {
		t.Errorf("replaced %v, deleted %v, error %v; want nothing", replaced, s.deleted, err)
	}
	if replaced, err := stages.ReplaceStaleOpenBaoPods(context.Background(), fake.NewClientset(), fast); err != nil || len(replaced) != 0 {
		t.Errorf("without the secret store: replaced %v, error %v", replaced, err)
	}
}

// A replacement that does not become ready stops the run: the other pods
// keep running, so the secret store keeps its majority.
func TestAReplacementThatStaysUnreadyStopsTheRest(t *testing.T) {
	s := newSecretStore(t, storeReplica(0, oldRevision, true), storeReplica(1, oldRevision, true), storeReplica(2, oldRevision, true))
	s.replacementReady = false
	replaced, err := stages.ReplaceStaleOpenBaoPods(context.Background(), s.kube, fast)
	if err == nil || !strings.Contains(err.Error(), "openbao-2") {
		t.Fatalf("error %v, want one that names openbao-2", err)
	}
	if len(replaced) != 0 || !slices.Equal(s.deleted, []string{"openbao-2"}) {
		t.Errorf("replaced %v, deleted %v; want only openbao-2 deleted and none reported replaced", replaced, s.deleted)
	}
	if rev := s.revisions(t); rev["openbao-0"] != oldRevision || rev["openbao-1"] != oldRevision {
		t.Errorf("the other pods were touched: %v", rev)
	}
}

// No pod is deleted while another replica is not ready: two replicas down
// would leave the secret store without a majority.
func TestNoPodIsReplacedWhileAnotherIsNotReady(t *testing.T) {
	s := newSecretStore(t, storeReplica(0, oldRevision, true), storeReplica(1, newRevision, false), storeReplica(2, oldRevision, true))
	replaced, err := stages.ReplaceStaleOpenBaoPods(context.Background(), s.kube, fast)
	if err == nil || !strings.Contains(err.Error(), "openbao-1") {
		t.Fatalf("error %v, want one that names openbao-1", err)
	}
	if len(replaced) != 0 || len(s.deleted) != 0 {
		t.Errorf("replaced %v, deleted %v; want nothing", replaced, s.deleted)
	}
}

// A stale pod that is itself not ready is replaced: the others are ready,
// and the new template may be what it needs.
func TestAStalePodThatIsNotReadyIsReplaced(t *testing.T) {
	s := newSecretStore(t, storeReplica(0, newRevision, true), storeReplica(1, newRevision, true), storeReplica(2, oldRevision, false))
	replaced, err := stages.ReplaceStaleOpenBaoPods(context.Background(), s.kube, fast)
	if err != nil || !slices.Equal(replaced, []string{"openbao-2"}) {
		t.Errorf("replaced %v, error %v; want openbao-2", replaced, err)
	}
}

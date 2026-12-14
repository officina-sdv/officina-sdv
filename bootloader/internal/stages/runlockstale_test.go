// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"testing"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// tofuLockAnnotation is where OpenTofu's kubernetes backend keeps a state
// lock on its Lease, with or without a holder identity.
const tofuLockAnnotation = "app.terraform.io/lock-info"

// A run that was stopped (docker stop) leaves OpenTofu's state lock behind:
// the Lease holds the lock information in its annotation and has no holder.
// While the run lock is held such a lock can only be stale, so the next run
// releases it before its step runs, not only when it ends; otherwise its
// own plan fails with "the state is already locked by another tofu client".
func TestStaleStateLockReleasedBeforeTheStep(t *testing.T) {
	f := newLockFixture(t, true)
	stale := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{
		Name: "lock-tfstate-default-stage3", Namespace: stages.SystemNamespace,
		Annotations: map[string]string{tofuLockAnnotation: `{"ID":"f9c69c50","Operation":"OperationTypeApply"}`},
	}}
	if _, err := f.kube.CoordinationV1().Leases(stages.SystemNamespace).Create(context.Background(), stale, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	locked := func() bool {
		l := f.lease(t, "lock-tfstate-default-stage3")
		_, ok := l.Annotations[tofuLockAnnotation]
		return held(l) || ok
	}
	ran := false
	err := stages.WithRunLock(context.Background(), f.opts("apply", "01RUNB"), func(context.Context) error {
		ran = true
		if locked() {
			t.Error("the stale state lock is still held when the step runs")
		}
		// OpenTofu locks again, holding the annotation, and the step stops.
		l := f.lease(t, "lock-tfstate-default-stage3")
		l.Annotations = map[string]string{tofuLockAnnotation: `{"ID":"0a1b2c3d"}`}
		if _, err := f.kube.CoordinationV1().Leases(stages.SystemNamespace).Update(context.Background(), l, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if err != nil || !ran {
		t.Fatalf("run: %v (step ran %v)", err, ran)
	}
	if locked() {
		t.Error("the state lock is still held after the run")
	}
}

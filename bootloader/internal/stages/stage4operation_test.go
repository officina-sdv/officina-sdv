// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// withMessage gives an Application's sync operation the message Argo CD
// records with its phase.
func withMessage(u *unstructured.Unstructured, message string) *unstructured.Unstructured {
	_ = unstructured.SetNestedField(u.Object, message, "status", "operationState", "message")
	return u
}

// Argo CD reports an Application as Synced and Healthy as soon as its
// objects are applied, while the jobs it runs after the sync (the sign-on
// set-up among them) are still running or have failed; only the sync
// operation tells. Stage 4 does not take an Application as reconciled while
// its sync operation at the run's revision has not succeeded, and names the
// Application, the operation's phase and its message.
func TestStage4RefusesAnUnfinishedOrFailedSyncOperation(t *testing.T) {
	const hookFailed = "one or more tasks completed unsuccessfully (retried 10 times)."
	cases := map[string]struct {
		app  *unstructured.Unstructured
		want string
	}{
		"failed": {
			withMessage(withOperation(application("handshake", "Synced", "Healthy", gitRev), "Failed", gitRev), hookFailed),
			"handshake (operation Failed: " + hookFailed + ")",
		},
		"error": {
			withMessage(withOperation(application("handshake", "Synced", "Healthy", gitRev), "Error", gitRev), "the sync could not start"),
			"handshake (operation Error: the sync could not start)",
		},
		"still running": {
			withMessage(withOperation(application("handshake", "Synced", "Healthy", gitRev), "Running", gitRev), "waiting for completion of hook batch/Job/officina-handshake-sso"),
			"handshake (operation Running: waiting for completion of hook batch/Job/officina-handshake-sso)",
		},
	}
	for name, c := range cases {
		dyn := gitopsCluster(application("officina-sdv", "Synced", "Healthy", gitRev), c.app, cephCluster("rook-ceph", "HEALTH_OK"))
		err := newStage4(dyn).Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want it to name %q", name, err, c.want)
		}
	}
}

// A sync operation that succeeded at the run's revision, an operation at an
// earlier revision (whatever its end) and an Application without any
// operation do not hold stage 4 back.
func TestStage4AcceptsSucceededAndEarlierSyncOperations(t *testing.T) {
	objs := []runtime.Object{
		withOperation(application("officina-sdv", "Synced", "Healthy", gitRev), "Succeeded", gitRev),
		withOperation(application("handshake", "Synced", "Healthy", gitRev), "Succeeded", gitRev),
		withMessage(withOperation(application("databases", "Synced", "Healthy", gitRev), "Failed", oldRev), "an earlier revision's failure"),
		application("object-store", "Synced", "Healthy", gitRev),
		cephCluster("rook-ceph", "HEALTH_OK"),
	}
	if err := newStage4(gitopsCluster(objs...)).Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatal(err)
	}
}

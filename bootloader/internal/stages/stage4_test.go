// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const gitRev = "0123456789abcdef0123456789abcdef01234567"

var (
	appGVR  = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}
	cephGVR = schema.GroupVersionResource{Group: "ceph.rook.io", Version: "v1", Resource: "cephclusters"}
)

func application(name, sync, health, rev string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("argoproj.io/v1alpha1")
	u.SetKind("Application")
	u.SetNamespace("argocd")
	u.SetName(name)
	_ = unstructured.SetNestedField(u.Object, sync, "status", "sync", "status")
	_ = unstructured.SetNestedField(u.Object, rev, "status", "sync", "revision")
	_ = unstructured.SetNestedField(u.Object, health, "status", "health", "status")
	return u
}

func cephCluster(name, health string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("ceph.rook.io/v1")
	u.SetKind("CephCluster")
	u.SetNamespace("rook-ceph")
	u.SetName(name)
	if health != "" {
		_ = unstructured.SetNestedField(u.Object, health, "status", "ceph", "health")
	}
	return u
}

func gitopsCluster(objs ...runtime.Object) *dynfake.FakeDynamicClient {
	return dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{appGVR: "ApplicationList", cephGVR: "CephClusterList"}, objs...)
}

func newStage4(dyn dynamic.Interface) *stages.Stage4 {
	cfg := labConfig()
	cfg.Git.Revision = gitRev
	return &stages.Stage4{
		Config:  cfg,
		Dynamic: func(context.Context) (dynamic.Interface, error) { return dyn, nil },
		Poller:  stages.Poller{Timeout: 50 * time.Millisecond, Interval: time.Millisecond},
		Log:     discardLog(),
	}
}

func TestStage4WaitsForEveryApplicationAndCeph(t *testing.T) {
	dyn := gitopsCluster(
		application("officina-sdv", "Synced", "Healthy", gitRev),
		application("namespaces", "Synced", "Healthy", gitRev),
		application("object-store", "Synced", "Healthy", gitRev),
		cephCluster("rook-ceph", "HEALTH_OK"),
	)
	s4 := newStage4(dyn)
	if s4.Number() != 4 || s4.Name() != stages.Stage4Name {
		t.Errorf("stage %d %s", s4.Number(), s4.Name())
	}
	if err := s4.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatal(err)
	}
	// Stage 4 only reads.
	for _, a := range dyn.Actions() {
		if a.GetVerb() != "list" {
			t.Errorf("stage 4 made a %s call", a.GetVerb())
		}
	}
}

func TestStage4NamesWhatIsNotReconciled(t *testing.T) {
	cases := map[string]struct {
		objs []runtime.Object
		want string
	}{
		"no root application": {
			[]runtime.Object{application("namespaces", "Synced", "Healthy", gitRev), cephCluster("rook-ceph", "HEALTH_OK")},
			"root application officina-sdv does not exist",
		},
		"child out of sync": {
			[]runtime.Object{application("officina-sdv", "Synced", "Healthy", gitRev), application("databases", "OutOfSync", "Progressing", gitRev), cephCluster("rook-ceph", "HEALTH_OK")},
			"databases (OutOfSync, Progressing",
		},
		"another revision": {
			[]runtime.Object{application("officina-sdv", "Synced", "Healthy", "fedcba9876543210"), cephCluster("rook-ceph", "HEALTH_OK")},
			"officina-sdv (Synced, Healthy, fedcba987654)",
		},
		"no status yet": {
			[]runtime.Object{application("officina-sdv", "", "", "")},
			"officina-sdv (unknown, unknown, no revision)",
		},
		"ceph warning": {
			[]runtime.Object{application("officina-sdv", "Synced", "Healthy", gitRev), cephCluster("rook-ceph", "HEALTH_WARN")},
			"Ceph reports HEALTH_WARN",
		},
		"no ceph cluster": {
			[]runtime.Object{application("officina-sdv", "Synced", "Healthy", gitRev)},
			"no CephCluster in rook-ceph",
		},
		"ceph without status": {
			[]runtime.Object{application("officina-sdv", "Synced", "Healthy", gitRev), cephCluster("rook-ceph", "")},
			"Ceph reports unknown",
		},
		"two ceph clusters": {
			[]runtime.Object{application("officina-sdv", "Synced", "Healthy", gitRev), cephCluster("a", "HEALTH_OK"), cephCluster("b", "HEALTH_OK")},
			"more than one CephCluster",
		},
	}
	for name, c := range cases {
		err := newStage4(gitopsCluster(c.objs...)).Run(context.Background(), &stages.RunContext{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want it to name %q", name, err, c.want)
		}
	}
	s4 := newStage4(nil)
	s4.Dynamic = func(context.Context) (dynamic.Interface, error) { return nil, errors.New("no cluster yet") }
	if err := s4.Run(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "needs the cluster") {
		t.Errorf("no cluster: %v", err)
	}
}

func TestStage4DefaultsAndListErrors(t *testing.T) {
	dyn := gitopsCluster()
	ctx := context.Background()
	if ok, msg, err := stages.ApplicationsHealthy(ctx, dyn, gitRev); ok || err != nil || !strings.Contains(msg, "does not exist") {
		t.Errorf("empty cluster: %v %q %v", ok, msg, err)
	}
	broken := gitopsCluster()
	broken.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("the API server does not answer")
	})
	if _, _, err := stages.ApplicationsHealthy(ctx, broken, gitRev); err == nil {
		t.Error("a list without the Application kind passed")
	}
	if _, _, err := stages.CephHealthy(ctx, broken); err == nil {
		t.Error("a list without the CephCluster kind passed")
	}
	// Without a poller of its own, stage 4 waits with its defaults; a
	// cancelled context ends the wait at once.
	s4 := newStage4(gitopsCluster(application("officina-sdv", "Synced", "Healthy", gitRev), cephCluster("rook-ceph", "HEALTH_OK")))
	s4.Poller = stages.Poller{}
	if err := s4.Run(ctx, nil); err != nil {
		t.Errorf("default poller: %v", err)
	}
}

func TestStage4OptInCannotUseBareHealthOK(t *testing.T) {
	dyn := gitopsCluster(application("officina-sdv", "Synced", "Healthy", gitRev), cephCluster("rook-ceph", "HEALTH_OK"))
	s := newStage4(dyn)
	s.Config.PoC.CephAuthWarningReadiness.Enabled = true
	if err := s.Run(context.Background(), nil); err == nil {
		t.Fatal("opt-in trusted bare HEALTH_OK without desired policy or receipt")
	}
}

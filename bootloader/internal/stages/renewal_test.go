// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// shortLivedCluster is a cluster as a run reaches it with a credential that
// ends: each client it hands out serves a few calls and is refused as
// Unauthorized afterwards. Like the run's certificate, a client is replaced
// shortly before it ends, but only when the cluster is asked for again.
type shortLivedCluster struct {
	// life is the number of calls one client serves.
	life int
	// objects is the cluster's content after a number of calls.
	objects func(calls int) []runtime.Object

	calls, issued, end int
	current            *dynfake.FakeDynamicClient
}

func (c *shortLivedCluster) dynamic(context.Context) (dynamic.Interface, error) {
	if c.current == nil || c.calls >= c.end-1 {
		end := c.calls + c.life
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
			map[schema.GroupVersionResource]string{appGVR: "ApplicationList", cephGVR: "CephClusterList", workflowGVR: "WorkflowList"},
			c.objects(c.calls)...)
		dyn.PrependReactor("*", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
			c.calls++
			if c.calls > end {
				return true, nil, apierrors.NewUnauthorized("Unauthorized")
			}
			return false, nil, nil
		})
		c.current, c.end = dyn, end
		c.issued++
	}
	return c.current, nil
}

// The wait for the GitOps applications may last an hour, as long as the
// run's cluster certificate. Stage 4 asks for the cluster again on every
// attempt, so the wait goes on with the renewed certificate; with the client
// it held at its start, every attempt after the certificate's end would be
// refused.
func TestStage4WaitOutlastsTheRunCertificate(t *testing.T) {
	const syncedAfter = 8
	c := &shortLivedCluster{life: 4, objects: func(calls int) []runtime.Object {
		sync := "OutOfSync"
		if calls >= syncedAfter {
			sync = "Synced"
		}
		return []runtime.Object{
			application("officina-sdv", "Synced", "Healthy", gitRev),
			application("admission", sync, "Healthy", gitRev),
			cephCluster("rook-ceph", "HEALTH_OK"),
		}
	}}
	s4 := newStage4(nil)
	s4.Dynamic = c.dynamic
	s4.Poller = stages.Poller{Timeout: 500 * time.Millisecond, Interval: time.Millisecond}
	if err := s4.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatalf("stage 4 with a certificate that ended during its wait: %v", err)
	}
	if c.issued < 2 || c.calls <= c.life {
		t.Errorf("%d credential(s) for %d calls: the wait did not outlast the first one", c.issued, c.calls)
	}
}

// The wait for a workflow may last an hour too: it asks for the cluster
// again on every attempt.
func TestWorkflowWaitOutlastsTheRunCertificate(t *testing.T) {
	const doneAfter = 8
	c := &shortLivedCluster{life: 4, objects: func(calls int) []runtime.Object {
		wf := &unstructured.Unstructured{}
		wf.SetAPIVersion("argoproj.io/v1alpha1")
		wf.SetKind("Workflow")
		wf.SetNamespace("officina-handshake")
		wf.SetName("rotation-1")
		phase := "Running"
		if calls >= doneAfter {
			phase = "Succeeded"
		}
		_ = unstructured.SetNestedField(wf.Object, phase, "status", "phase")
		return []runtime.Object{wf}
	}}
	ctx := context.Background()
	held, err := c.dynamic(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w := stages.ArgoWorkflows{Dynamic: held, Cluster: c.dynamic, Poller: stages.Poller{Timeout: 500 * time.Millisecond, Interval: time.Millisecond}}
	out, err := w.Wait(ctx, "officina-handshake", "rotation-1")
	if err != nil || out.Phase != "Succeeded" {
		t.Fatalf("workflow wait with a certificate that ended meanwhile: %+v, %v", out, err)
	}
	if c.issued < 2 {
		t.Errorf("%d credential(s): the wait did not outlast the first one", c.issued)
	}
}

// sharedClient returns another client of the same cluster.
func sharedClient(of *fake.Clientset) *fake.Clientset {
	c := &fake.Clientset{}
	c.AddReactor("*", "*", k8stesting.ObjectReaction(of.Tracker()))
	return c
}

// The run renews its Lease every few seconds for as long as it lasts, and
// releases it at its end. Both ask for the cluster again: a run that outlasts
// its certificate keeps the lock, and does not leave it behind for the next
// run to wait out.
func TestRunLockOutlastsTheRunCertificate(t *testing.T) {
	f := newLockFixture(t, true)
	var expired atomic.Bool
	f.kube.PrependReactor("*", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		if expired.Load() {
			return true, nil, apierrors.NewUnauthorized("Unauthorized")
		}
		return false, nil, nil
	})
	renewed := sharedClient(f.kube)

	var mu sync.Mutex
	clock := lockNow
	o := f.opts("apply", "01JRUNLONG")
	o.RenewInterval = 5 * time.Millisecond
	o.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		clock = clock.Add(time.Second)
		return clock
	}
	asked := 0
	o.Cluster = func(context.Context) (kubernetes.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		asked++
		if expired.Load() {
			return renewed, nil
		}
		return f.kube, nil
	}

	err := stages.WithRunLock(context.Background(), o, func(ctx context.Context) error {
		expired.Store(true)
		at := o.Now()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			l, err := renewed.CoordinationV1().Leases(stages.SystemNamespace).Get(ctx, stages.RunLeaseName, metav1.GetOptions{})
			if err == nil && l.Spec.RenewTime != nil && l.Spec.RenewTime.After(at) {
				return nil
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Error("the Lease was not renewed after the first certificate ended")
		return nil
	})
	if err != nil {
		t.Errorf("the run lock with a certificate that ended during the run: %v", err)
	}
	if _, err := renewed.CoordinationV1().Leases(stages.SystemNamespace).Get(context.Background(), stages.RunLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("the run left its Lease behind: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked == 0 {
		t.Error("the run lock never asked for the cluster again")
	}
}

// A cluster that cannot be asked again right now (a renewal that failed
// while the certificate still serves) keeps the client the lock started
// with.
func TestRunLockKeepsItsClientWhenTheClusterCannotBeAsked(t *testing.T) {
	f := newLockFixture(t, true)
	o := f.opts("apply", "01JRUNKEEP")
	o.Cluster = func(context.Context) (kubernetes.Interface, error) {
		return nil, context.DeadlineExceeded
	}
	if err := stages.WithRunLock(context.Background(), o, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := f.kube.CoordinationV1().Leases(stages.SystemNamespace).Get(context.Background(), stages.RunLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("the run left its Lease behind: %v", err)
	}
}

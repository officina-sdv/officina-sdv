// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// shortLivedLab is a cluster reached with certificates that end: the client
// of a certificate is refused as Unauthorized once the certificate has
// ended, and every certificate reaches the same cluster.
type shortLivedLab struct {
	mu      sync.Mutex
	now     time.Time
	obtains int
	cluster *fake.Clientset
}

func newShortLivedLab() *shortLivedLab {
	return &shortLivedLab{now: time.Date(2026, 11, 24, 16, 25, 0, 0, time.UTC), cluster: fake.NewClientset()}
}

func (l *shortLivedLab) clock() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.now
}

func (l *shortLivedLab) advance(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = l.now.Add(d)
}

func (l *shortLivedLab) obtained() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.obtains
}

// credential is the run's credential for the lab, with the hour-long
// certificates of the deployer.
func (l *shortLivedLab) credential() *clusterCredential {
	return &clusterCredential{
		runID: s3RunID,
		now:   l.clock,
		obtain: func(context.Context) (*identity.Credential, error) {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.obtains++
			return &identity.Credential{Kubeconfig: "kubeconfig", NotAfter: l.now.Add(identity.CredentialLifetime)}, nil
		},
		connect: func(cred *identity.Credential) (kubernetes.Interface, error) {
			c := &fake.Clientset{}
			c.AddReactor("*", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
				if !l.clock().Before(cred.NotAfter) {
					return true, nil, apierrors.NewUnauthorized("Unauthorized")
				}
				return k8stesting.ObjectReaction(l.cluster.Tracker())(a)
			})
			return c, nil
		},
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// A stage may wait, or run another program, for longer than the run's
// certificate has left, without asking for the cluster meanwhile. The run
// keeps its certificate fresh by itself: it is renewed before it ends,
// whatever the stages do.
func TestRunKeepsItsCertificateFresh(t *testing.T) {
	lab := newShortLivedLab()
	c := lab.credential()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := c.client(ctx); err != nil || lab.obtained() != 1 {
		t.Fatalf("first client: %v, %d certificates", err, lab.obtained())
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.keepFresh(ctx, time.Millisecond)
	}()
	// Half an hour in, the certificate is kept.
	lab.advance(30 * time.Minute)
	time.Sleep(20 * time.Millisecond)
	if n := lab.obtained(); n != 1 {
		t.Errorf("%d certificates after 30 minutes, want the first one kept", n)
	}
	// Within ten minutes of its end, it is renewed without anyone asking.
	lab.advance(22 * time.Minute)
	waitFor(t, "the certificate was not renewed before its end", func() bool { return lab.obtained() >= 2 })
	cancel()
	<-done
}

// On a fresh lab the run holds no certificate, and keeping it fresh asks no
// server for one: stage 1 has not created the cluster yet.
func TestKeepingFreshNeverAsksAFreshLabForACertificate(t *testing.T) {
	lab := newShortLivedLab()
	c := lab.credential()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.keepFresh(ctx, time.Millisecond)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	if n := lab.obtained(); n != 0 {
		t.Errorf("%d certificates requested on a fresh lab", n)
	}
}

// A command under the run lock that outlasts its certificate keeps the
// lock: the Lease is renewed with the renewed certificate while the step
// runs, and released at the end.
func TestCommandUnderTheRunLockOutlastsItsCertificate(t *testing.T) {
	lab := newShortLivedLab()
	c := lab.credential()
	ctx := context.Background()
	first, err := c.client(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ticks atomic.Int64
	s := &session{
		d: deps{
			stdout: io.Discard, stderr: io.Discard, stateDir: t.TempDir(), cluster: c, kube: c.client,
			// The Lease's clock: every reading is later than the one before.
			now: func() time.Time { return lab.clock().Add(time.Duration(ticks.Add(1)) * time.Millisecond) },
		},
		runID: s3RunID, kube: first,
		run: audit.Run{ID: s3RunID, Operation: "apply", Target: "lab"},
	}
	restore := runLockRenewInterval
	runLockRenewInterval = 5 * time.Millisecond
	defer func() { runLockRenewInterval = restore }()

	leases := lab.cluster.CoordinationV1().Leases(stages.SystemNamespace)
	err = s.withLock(ctx, func(ctx context.Context) error {
		// The step lasts until after the first certificate has ended.
		lab.advance(61 * time.Minute)
		ended := s.d.now()
		waitFor(t, "the Lease was not renewed after the first certificate ended", func() bool {
			l, err := leases.Get(ctx, stages.RunLeaseName, metav1.GetOptions{})
			return err == nil && l.Spec.RenewTime != nil && l.Spec.RenewTime.After(ended)
		})
		return nil
	})
	if err != nil {
		t.Errorf("a command that outlasted its certificate: %v", err)
	}
	if _, err := leases.Get(ctx, stages.RunLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("the command left its Lease behind: %v", err)
	}
	if n := lab.obtained(); n < 2 {
		t.Errorf("%d certificate(s): none was renewed during the step", n)
	}
}

// The session's own client is the one of the renewed certificate once a
// stage starts; a fresh lab still has none.
func TestSessionClientFollowsTheRenewedCertificate(t *testing.T) {
	lab := newShortLivedLab()
	c := lab.credential()
	ctx := context.Background()
	s := &session{d: deps{cluster: c, kube: c.client}}
	s.refreshKube(ctx)
	if s.kube != nil || lab.obtained() != 0 {
		t.Fatalf("a fresh lab: client %v after %d certificates", s.kube, lab.obtained())
	}
	first, err := c.client(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.kube = first
	lab.advance(55 * time.Minute)
	s.refreshKube(ctx)
	if s.kube == first || lab.obtained() != 2 {
		t.Errorf("after 55 minutes: same client %t, %d certificates; want the renewed one", s.kube == first, lab.obtained())
	}
	if _, err := s.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{}); err != nil {
		t.Errorf("the session's client: %v", err)
	}
}

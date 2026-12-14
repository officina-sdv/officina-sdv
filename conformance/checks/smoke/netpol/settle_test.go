// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package netpol

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	networkingv1 "k8s.io/api/networking/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

// lateSource answers without policies in some namespaces for its first
// readings, as before the admission controller generated them.
type lateSource struct {
	testSource
	late    map[string]bool
	readsOf map[string]int
	after   int
}

func (s *lateSource) Policies(ctx context.Context, ns string) ([]networkingv1.NetworkPolicy, error) {
	s.readsOf[ns]++
	if s.late[ns] && s.readsOf[ns] <= s.after {
		return nil, nil
	}
	return s.testSource.Policies(ctx, ns)
}

// TestMain lets the other tests decide on the first reading.
func TestMain(m *testing.M) {
	settle.wait = 0
	os.Exit(m.Run())
}

func withSettle(t *testing.T, wait time.Duration) {
	t.Helper()
	saved := settle
	t.Cleanup(func() { settle = saved })
	settle.wait, settle.poll = wait, time.Millisecond
}

// Kyverno generates the default-deny policies of existing namespaces in the
// background, shortly after its configuration admits them: the check reads
// the policies again until they are there or the settling time ends.
func TestGeneratedPoliciesWithinTheSettlingTime(t *testing.T) {
	withSettle(t, 5*time.Second)
	src := &lateSource{
		testSource: testSource{KubeSource{labkittest.Kube(lab("")...)}, ok, timeout},
		late:       map[string]bool{"kube-public": true, "kube-node-lease": true},
		readsOf:    map[string]int{},
		after:      2,
	}
	rep, err := EvaluateWith(context.Background(), src, existing, Options{SweeperLocked: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v, want pass once the generated policies exist", rep.Verdict, rep.Observations)
	}

	// Policies that never come fail once the settling time has passed.
	withSettle(t, 20*time.Millisecond)
	src.readsOf, src.after = map[string]int{}, 1<<30
	start := time.Now()
	rep, err = EvaluateWith(context.Background(), src, existing, Options{SweeperLocked: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "kube-public has no default-deny") {
		t.Fatalf("verdict %s: %v, want a failure naming kube-public", rep.Verdict, rep.Observations)
	}
	if time.Since(start) < 20*time.Millisecond || src.readsOf["kube-public"] < 2 {
		t.Errorf("decided after %s and %d readings, want readings until the settling time ended", time.Since(start), src.readsOf["kube-public"])
	}
}

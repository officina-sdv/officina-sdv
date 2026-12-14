// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package foundationonly

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

// withoutSweeper is the foundation of a lab whose lock has no sweeper image.
func withoutSweeper() []runtime.Object {
	var out []runtime.Object
	for _, o := range foundation() {
		if d, ok := o.(interface{ GetName() string }); ok && d.GetName() == "officina-sweeper" {
			continue
		}
		out = append(out, o)
	}
	return out
}

// The infrastructure layer installs the sweeper once its image is in the
// lock, and not before; the check requires it exactly then.
func TestSweeperIsRequiredOnceLocked(t *testing.T) {
	src := kubeSource{labkittest.Kube(withoutSweeper()...)}
	rep, err := EvaluateWith(context.Background(), src, Options{SweeperLocked: false})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Errorf("no sweeper in the lock, none installed: verdict %s: %v", rep.Verdict, rep.Observations)
	}
	rep, err = EvaluateWith(context.Background(), src, Options{SweeperLocked: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "officina-sweeper (stage3) is not installed") {
		t.Errorf("sweeper in the lock, none installed: verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

// The check reads the lock of the run's repository: a lab without the
// sweeper passes exactly while that lock has no sweeper image.
func TestRunReadsTheSweeperFromTheLock(t *testing.T) {
	const repo = "../../../.."
	l, err := labkit.LoadLock(repo)
	if err != nil {
		t.Fatal(err)
	}
	want := checks.Pass
	for _, c := range l.Components {
		if c.Name == "officina-sweeper" {
			want = checks.Fail
		}
	}
	saved := newSource
	t.Cleanup(func() { newSource = saved })
	newSource = func(*checks.Env) (Source, error) { return kubeSource{labkittest.Kube(withoutSweeper()...)}, nil }
	res := checks.Execute(context.Background(), Check, &checks.Env{RepoRoot: repo})
	if res.Verdict != want {
		t.Errorf("verdict %s, want %s: %v", res.Verdict, want, res.Observations)
	}
}

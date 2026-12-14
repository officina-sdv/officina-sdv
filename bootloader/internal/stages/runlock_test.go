// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

var lockNow = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

const renewInterval = 10 * time.Second

// stubRoles is the injected role check: it allows every operation, or denies
// it as an auditor would be denied.
type stubRoles struct {
	deny  bool
	calls []string
}

type deniedError struct{}

func (deniedError) Error() string {
	return "role not sufficient: officina-auditor may not run this command"
}
func (deniedError) ExitCode() int { return 9 }

func (s *stubRoles) Check(_ context.Context, operation string) error {
	s.calls = append(s.calls, operation)
	if s.deny {
		return deniedError{}
	}
	return nil
}

// stepError is a failing step with an exit status, like a blocker found by preflight.
type stepError struct{ code int }

func (e stepError) Error() string { return "step failed" }
func (e stepError) ExitCode() int { return e.code }

type auditCall struct {
	action  string
	details map[string]string
}

type lockFixture struct {
	dir    string
	ssh    *remotetest.Fake
	kube   *fake.Clientset
	roles  *stubRoles
	audits []auditCall
}

func newLockFixture(t *testing.T, cluster bool) *lockFixture {
	t.Helper()
	f := &lockFixture{dir: t.TempDir(), ssh: &remotetest.Fake{}, roles: &stubRoles{}}
	if cluster {
		f.kube = fake.NewSimpleClientset()
	}
	return f
}

func (f *lockFixture) opts(op, runID string) stages.RunLockOptions {
	o := stages.RunLockOptions{
		StateDir:      f.dir,
		Operation:     op,
		Holder:        runID,
		Roles:         f.roles,
		Transport:     f.ssh,
		TofuStages:    []string{"stage2", "stage3"},
		RenewInterval: renewInterval,
		Now:           func() time.Time { return lockNow },
		Audit: func(action string, details map[string]string) {
			f.audits = append(f.audits, auditCall{action, details})
		},
	}
	if f.kube != nil {
		o.Kube = f.kube
	}
	return o
}

func exitStatus(t *testing.T, err error) int {
	t.Helper()
	var c interface{ ExitCode() int }
	if !errors.As(err, &c) {
		t.Fatalf("error %v carries no exit status", err)
	}
	return c.ExitCode()
}

// fileLockHeld reports whether another open file description holds run.lock.
func fileLockHeld(t *testing.T, dir string) bool {
	t.Helper()
	fh, err := os.OpenFile(filepath.Join(dir, stages.RunLockFile), os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("run.lock: %v", err)
	}
	defer func() { _ = fh.Close() }()
	err = syscall.Flock(int(fh.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		_ = syscall.Flock(int(fh.Fd()), syscall.LOCK_UN)
		return false
	}
	return errors.Is(err, syscall.EWOULDBLOCK)
}

func (f *lockFixture) lease(t *testing.T, name string) *coordinationv1.Lease {
	t.Helper()
	l, err := f.kube.CoordinationV1().Leases(stages.SystemNamespace).Get(context.Background(), name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func held(l *coordinationv1.Lease) bool {
	return l != nil && l.Spec.HolderIdentity != nil && *l.Spec.HolderIdentity != ""
}

func (f *lockFixture) putLease(t *testing.T, name, holder string, renewed time.Time) {
	t.Helper()
	secs := int32(3 * renewInterval / time.Second)
	l := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: stages.SystemNamespace},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       &holder,
			LeaseDurationSeconds: &secs,
			RenewTime:            &metav1.MicroTime{Time: renewed},
		},
	}
	if _, err := f.kube.CoordinationV1().Leases(stages.SystemNamespace).Create(context.Background(), l, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func (f *lockFixture) requireNoServerWrite(t *testing.T) {
	t.Helper()
	if w := f.ssh.Writes(); len(w) != 0 {
		t.Errorf("the run lock wrote on a server: %+v", w)
	}
}

func TestFileLockBeforeTheCluster(t *testing.T) {
	f := newLockFixture(t, false)
	ran := false
	err := stages.WithRunLock(context.Background(), f.opts("plan", "01RUNA"), func(context.Context) error {
		ran = true
		if !fileLockHeld(t, f.dir) {
			t.Error("run.lock is not held during the run")
		}
		return nil
	})
	if err != nil || !ran {
		t.Fatalf("run: %v (step ran: %v)", err, ran)
	}
	if fileLockHeld(t, f.dir) {
		t.Error("run.lock still held after the run")
	}
	f.requireNoServerWrite(t)
	if len(f.ssh.Calls()) != 0 {
		t.Errorf("the run lock opened server sessions: %+v", f.ssh.Calls())
	}
}

func TestSecondRunIsRefused(t *testing.T) {
	for _, cluster := range []bool{false, true} {
		f := newLockFixture(t, cluster)
		err := stages.WithRunLock(context.Background(), f.opts("apply", "01RUNA"), func(ctx context.Context) error {
			inner := stages.WithRunLock(ctx, f.opts("plan", "01RUNB"), func(context.Context) error {
				t.Error("second run started while the first holds the lock")
				return nil
			})
			if inner == nil || exitStatus(t, inner) != 7 || !errors.Is(inner, stages.ErrRunLockHeld) {
				t.Errorf("second run (cluster %v): %v, want exit 7", cluster, inner)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("first run (cluster %v): %v", cluster, err)
		}
	}

	// A live Lease held by a run from another state volume also refuses.
	f := newLockFixture(t, true)
	f.putLease(t, stages.RunLeaseName, "01OTHER", lockNow.Add(-renewInterval))
	err := stages.WithRunLock(context.Background(), f.opts("apply", "01RUNA"), func(context.Context) error {
		t.Error("run started while another holds the Lease")
		return nil
	})
	if err == nil || exitStatus(t, err) != 7 {
		t.Errorf("live lease: %v, want exit 7", err)
	}
	if l := f.lease(t, stages.RunLeaseName); l == nil || *l.Spec.HolderIdentity != "01OTHER" {
		t.Errorf("the live lease was changed: %+v", l)
	}
	if fileLockHeld(t, f.dir) {
		t.Error("run.lock still held after the refusal")
	}
}

func TestLeaseAndStateLocksReleased(t *testing.T) {
	for _, c := range []struct {
		op   string
		step error
		want int
	}{
		{"plan", nil, 0},
		{"apply", nil, 0},
		{"plan", stepError{3}, 3},
		{"apply", stepError{3}, 3},
	} {
		f := newLockFixture(t, true)
		err := stages.WithRunLock(context.Background(), f.opts(c.op, "01RUNA"), func(ctx context.Context) error {
			l := f.lease(t, stages.RunLeaseName)
			if !held(l) || *l.Spec.HolderIdentity != "01RUNA" {
				t.Errorf("%s: Lease not held by the run: %+v", c.op, l)
			}
			if !fileLockHeld(t, f.dir) {
				t.Errorf("%s: the file lock is not taken with the Lease", c.op)
			}
			// OpenTofu took its state lock and the step stops before it is released.
			f.putLease(t, "lock-tfstate-default-stage2", "01RUNA-tofu", lockNow)
			return c.step
		})
		if c.want == 0 && err != nil {
			t.Errorf("%s: %v", c.op, err)
		}
		if c.want != 0 && (err == nil || exitStatus(t, err) != c.want) {
			t.Errorf("%s: %v, want exit %d", c.op, err, c.want)
		}
		for _, name := range []string{stages.RunLeaseName, "lock-tfstate-default-stage2", "lock-tfstate-default-stage3"} {
			if held(f.lease(t, name)) {
				t.Errorf("%s (step error %v): %s still held after the run", c.op, c.step, name)
			}
		}
		f.requireNoServerWrite(t)
	}
}

func TestStaleLeaseIsTakenOverAndAudited(t *testing.T) {
	f := newLockFixture(t, true)
	f.putLease(t, stages.RunLeaseName, "01STALE", lockNow.Add(-4*renewInterval))
	err := stages.WithRunLock(context.Background(), f.opts("apply", "01RUNA"), func(context.Context) error {
		if l := f.lease(t, stages.RunLeaseName); !held(l) || *l.Spec.HolderIdentity != "01RUNA" {
			t.Errorf("stale lease not taken over: %+v", l)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("takeover: %v", err)
	}
	found := false
	for _, a := range f.audits {
		if strings.Contains(a.action, "takeover") && a.details["previousHolder"] == "01STALE" {
			found = true
		}
	}
	if !found {
		t.Errorf("takeover not audited: %+v", f.audits)
	}
}

func TestRoleCheckBeforeTheLock(t *testing.T) {
	f := newLockFixture(t, true)
	f.roles.deny = true
	err := stages.WithRunLock(context.Background(), f.opts("plan", "01RUNA"), func(context.Context) error {
		t.Error("an auditor's run reached its first step")
		return nil
	})
	if err == nil || exitStatus(t, err) != 9 {
		t.Fatalf("auditor plan: %v, want exit 9", err)
	}
	if len(f.roles.calls) != 1 || f.roles.calls[0] != "plan" {
		t.Errorf("role check calls: %v", f.roles.calls)
	}
	if len(f.ssh.Calls()) != 0 {
		t.Errorf("an auditor's run opened server sessions: %+v", f.ssh.Calls())
	}
	for _, a := range f.kube.Actions() {
		if a.GetResource().Resource == "leases" && a.GetVerb() != "get" && a.GetVerb() != "list" {
			t.Errorf("an auditor's run wrote a Lease: %s", a.GetVerb())
		}
	}
	if l := f.lease(t, stages.RunLeaseName); l != nil {
		t.Errorf("Lease created for a refused run: %+v", l)
	}
	if _, err := os.Stat(filepath.Join(f.dir, stages.RunLockFile)); err == nil && fileLockHeld(t, f.dir) {
		t.Error("run.lock held after a refused run")
	}
}

func TestRunLockRoleBinding(t *testing.T) {
	role, binding := stages.RunLockRBAC()
	if role.Namespace != stages.SystemNamespace || binding.Namespace != stages.SystemNamespace {
		t.Errorf("namespaces: role %s, binding %s", role.Namespace, binding.Namespace)
	}
	for _, r := range role.Rules {
		if len(r.APIGroups) != 1 || r.APIGroups[0] != "coordination.k8s.io" || len(r.Resources) != 1 || r.Resources[0] != "leases" {
			t.Errorf("rule outside Leases: %+v", r)
		}
		for _, n := range r.ResourceNames {
			if n != stages.RunLeaseName {
				t.Errorf("rule names another Lease: %s", n)
			}
		}
	}
	if binding.RoleRef.Kind != "Role" || binding.RoleRef.Name != role.Name {
		t.Errorf("binding refers to %+v", binding.RoleRef)
	}
	if len(binding.Subjects) == 0 {
		t.Fatal("binding has no subject")
	}
	for _, s := range binding.Subjects {
		if s.Kind != rbacv1.GroupKind || s.Name != "officina:deployer" {
			t.Errorf("subject %+v is not the deployer group officina:deployer", s)
		}
	}
}

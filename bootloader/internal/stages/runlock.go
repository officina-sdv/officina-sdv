// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// Run lock names.
const (
	// RunLockFile is the file lock on the deployer's state volume.
	RunLockFile = "run.lock"
	// SystemNamespace holds the deployer's cluster objects.
	SystemNamespace = "officina-system"
	// RunLeaseName is the Lease that serialises runs once the cluster exists.
	RunLeaseName = "officina-bootloader-run"
	// TofuLockPrefix is the prefix of the OpenTofu state-lock Leases.
	TofuLockPrefix = "lock-tfstate-default-"
	// ExitLockHeld is the exit status of a run refused because another runs.
	ExitLockHeld = 7
	// DefaultRenewInterval is how often the run renews its Lease.
	DefaultRenewInterval = 10 * time.Second
	// staleFactor times the renewal interval makes a Lease stale.
	staleFactor = 3
	// deployerGroup is the only subject of the run-lock Role binding: the
	// group of the deployer's client certificates (O=officina:deployer), the
	// group that ClusterRole officina-deployer is bound to.
	deployerGroup = "officina:deployer"
	// AuditLockTakeover is the audit action of a stale-lease takeover.
	AuditLockTakeover = "deployer.run-lock-takeover"
)

// ErrRunLockHeld means another run holds the lock.
var ErrRunLockHeld = errors.New("another deployer run holds the run lock")

// LockHeldError is a refusal because another run holds the lock (exit 7).
type LockHeldError struct {
	// Holder names the other run when it is known.
	Holder string
}

func (e *LockHeldError) Error() string {
	if e.Holder == "" {
		return ErrRunLockHeld.Error()
	}
	return ErrRunLockHeld.Error() + " (run " + e.Holder + ")"
}

// Unwrap lets errors.Is match ErrRunLockHeld.
func (e *LockHeldError) Unwrap() error { return ErrRunLockHeld }

// ExitCode implements the exit status of the refusal.
func (e *LockHeldError) ExitCode() int { return ExitLockHeld }

// RunLockOptions configure WithRunLock.
type RunLockOptions struct {
	// StateDir is the deployer's state volume.
	StateDir string
	// Operation is the command (plan, apply, ...), given to the role check.
	Operation string
	// Holder identifies the run (its runId).
	Holder string
	// Roles is checked before anything else.
	Roles identity.RoleChecker
	// Transport reaches the servers. The run lock never uses it: no lock is
	// kept on a server.
	Transport remote.Transport
	// Kube is the cluster once it exists; nil before stage 1 created it.
	Kube kubernetes.Interface
	// Cluster, when set, is asked for the cluster again at every renewal of
	// the Lease and at its release: a run may outlast its cluster
	// certificate. While it cannot answer, Kube is used.
	Cluster func(ctx context.Context) (kubernetes.Interface, error)
	// TofuStages are the OpenTofu stages whose state locks are released.
	TofuStages []string
	// RenewInterval is the Lease renewal interval.
	RenewInterval time.Duration
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
	// Audit records an audit event of the run.
	Audit func(action string, details map[string]string)
}

// cluster returns the cluster as the run reaches it now: asked again when
// Cluster is set, and Kube while that cannot answer.
func (o RunLockOptions) cluster(ctx context.Context) kubernetes.Interface {
	if o.Cluster != nil {
		if kube, err := o.Cluster(ctx); err == nil && kube != nil {
			return kube
		}
	}
	return o.Kube
}

// WithRunLock checks the operator's role, takes the run lock and runs step.
// The lock is first an exclusive file lock on the state volume; when the
// cluster exists it is also the Lease officina-system/officina-bootloader-run.
// Once it holds the Lease it releases the OpenTofu state locks a stopped run
// left behind. Before it returns, on success and on failure, it releases the Lease and
// every OpenTofu state lock of the run, then the file lock. The error of step
// is returned unchanged.
func WithRunLock(ctx context.Context, o RunLockOptions, step func(context.Context) error) (err error) {
	if o.Roles == nil {
		return errors.New("run lock: no role check configured")
	}
	if err := o.Roles.Check(ctx, o.Operation); err != nil {
		return err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.RenewInterval <= 0 {
		o.RenewInterval = DefaultRenewInterval
	}

	unlock, err := lockFile(filepath.Join(o.StateDir, RunLockFile))
	if err != nil {
		return err
	}
	defer unlock()

	if o.Kube == nil {
		return step(ctx)
	}
	if err := acquireLease(ctx, o); err != nil {
		return err
	}
	// A run stopped from outside leaves its OpenTofu state locks behind;
	// under the run lock they can only be stale.
	if err := releaseStateLocks(ctx, o); err != nil {
		_ = releaseLocks(context.WithoutCancel(ctx), o)
		return err
	}
	renewCtx, stopRenew := context.WithCancel(ctx)
	renewed := make(chan struct{})
	go func() {
		defer close(renewed)
		renewLease(renewCtx, o)
	}()
	defer func() {
		stopRenew()
		<-renewed
		// Release with a fresh context: the run's context may be cancelled.
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if rerr := releaseLocks(relCtx, o); rerr != nil && err == nil {
			err = rerr
		}
	}()
	return step(ctx)
}

// lockFile takes the exclusive, non-blocking file lock.
func lockFile(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	fh, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // the deployer's own state directory
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(fh.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits in int
		_ = fh.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, &LockHeldError{}
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() {
		_ = syscall.Flock(int(fh.Fd()), syscall.LOCK_UN) //nolint:gosec // a file descriptor fits in int
		_ = fh.Close()
	}, nil
}

func leaseSeconds(o RunLockOptions) *int32 {
	s := int32(staleFactor * o.RenewInterval / time.Second) //nolint:gosec // a few tens of seconds
	return &s
}

func acquireLease(ctx context.Context, o RunLockOptions) error {
	leases := o.cluster(ctx).CoordinationV1().Leases(SystemNamespace)
	now := metav1.NewMicroTime(o.Now())
	holder := o.Holder
	l, err := leases.Get(ctx, RunLeaseName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = leases.Create(ctx, &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Name: RunLeaseName, Namespace: SystemNamespace},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &holder,
				LeaseDurationSeconds: leaseSeconds(o),
				AcquireTime:          &now,
				RenewTime:            &now,
			},
		}, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			return &LockHeldError{}
		}
		return err
	}
	if err != nil {
		return fmt.Errorf("read the run Lease: %w", err)
	}
	if prev := deref(l.Spec.HolderIdentity); prev != "" {
		if !stale(l, o) {
			return &LockHeldError{Holder: prev}
		}
		if o.Audit != nil {
			o.Audit(AuditLockTakeover, map[string]string{
				"lease":          SystemNamespace + "/" + RunLeaseName,
				"previousHolder": prev,
				"renewTime":      renewTime(l).UTC().Format(time.RFC3339),
			})
		}
	}
	l.Spec.HolderIdentity = &holder
	l.Spec.LeaseDurationSeconds = leaseSeconds(o)
	l.Spec.AcquireTime = &now
	l.Spec.RenewTime = &now
	if _, err := leases.Update(ctx, l, metav1.UpdateOptions{}); err != nil {
		if apierrors.IsConflict(err) {
			return &LockHeldError{}
		}
		return fmt.Errorf("take the run Lease: %w", err)
	}
	return nil
}

func renewTime(l *coordinationv1.Lease) time.Time {
	switch {
	case l.Spec.RenewTime != nil:
		return l.Spec.RenewTime.Time
	case l.Spec.AcquireTime != nil:
		return l.Spec.AcquireTime.Time
	default:
		return l.CreationTimestamp.Time
	}
}

// stale reports whether the Lease was last renewed more than three renewal
// intervals ago.
func stale(l *coordinationv1.Lease, o RunLockOptions) bool {
	return o.Now().Sub(renewTime(l)) > staleFactor*o.RenewInterval
}

func renewLease(ctx context.Context, o RunLockOptions) {
	t := time.NewTicker(o.RenewInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			leases := o.cluster(ctx).CoordinationV1().Leases(SystemNamespace)
			l, err := leases.Get(ctx, RunLeaseName, metav1.GetOptions{})
			if err != nil || deref(l.Spec.HolderIdentity) != o.Holder {
				continue
			}
			now := metav1.NewMicroTime(o.Now())
			l.Spec.RenewTime = &now
			_, _ = leases.Update(ctx, l, metav1.UpdateOptions{})
		}
	}
}

// releaseLocks deletes the run Lease and clears the holder of every OpenTofu
// state-lock Lease. While the run lock is held, a held state lock can only be
// this run's or a stale one.
func releaseLocks(ctx context.Context, o RunLockOptions) error {
	leases := o.cluster(ctx).CoordinationV1().Leases(SystemNamespace)
	errs := []error{releaseStateLocks(ctx, o)}
	l, err := leases.Get(ctx, RunLeaseName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		errs = append(errs, fmt.Errorf("read the run Lease: %w", err))
	case deref(l.Spec.HolderIdentity) == o.Holder:
		if err := leases.Delete(ctx, RunLeaseName, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("release the run Lease: %w", err))
		}
	}
	return errors.Join(errs...)
}

// tofuLockInfo is the annotation in which OpenTofu's kubernetes backend keeps
// a state lock on its Lease (with or without a holder identity).
const tofuLockInfo = "app.terraform.io/lock-info"

// releaseStateLocks clears every OpenTofu state lock of the run's stages:
// the Lease's holder and its lock annotation.
func releaseStateLocks(ctx context.Context, o RunLockOptions) error {
	leases := o.cluster(ctx).CoordinationV1().Leases(SystemNamespace)
	var errs []error
	for _, s := range o.TofuStages {
		name := TofuLockPrefix + s
		l, err := leases.Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("read %s: %w", name, err))
			continue
		}
		_, annotated := l.Annotations[tofuLockInfo]
		if deref(l.Spec.HolderIdentity) == "" && !annotated {
			continue
		}
		l.Spec.HolderIdentity = nil
		delete(l.Annotations, tofuLockInfo)
		if _, err := leases.Update(ctx, l, metav1.UpdateOptions{}); err != nil {
			errs = append(errs, fmt.Errorf("release %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// RunLockRBAC returns the Role and RoleBinding on the run Lease. They are
// bound only to the deployer group officina:deployer, never to the subjects
// of officina-deployer-read.
func RunLockRBAC() (*rbacv1.Role, *rbacv1.RoleBinding) {
	const name = "officina-bootloader-run-lock"
	role := &rbacv1.Role{
		TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: SystemNamespace},
		Rules: []rbacv1.PolicyRule{
			// create cannot be limited by name; the binding limits who may.
			{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: []string{"create"}},
			{
				APIGroups:     []string{"coordination.k8s.io"},
				Resources:     []string{"leases"},
				ResourceNames: []string{RunLeaseName},
				Verbs:         []string{"get", "update", "delete"},
			},
		},
	}
	binding := &rbacv1.RoleBinding{
		TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: SystemNamespace},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: deployerGroup}},
	}
	return role, binding
}

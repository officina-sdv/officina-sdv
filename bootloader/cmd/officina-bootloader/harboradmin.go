// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
)

const (
	registryAdminUser = "admin"
	// registryAdminReason is the reason on the alert of the deployer's own
	// use of the registry admin account.
	registryAdminReason = "expected use by the deployer: registry configuration and image promotion of a run after installation"

	actionRegistryAdminIssue    = "deployer.registry-admin-issue"
	actionRegistryAdminRotation = "deployer.registry-admin-rotation"

	// registryAdminRechecks is how often a refusal of the install-time
	// password is asked again before it decides.
	registryAdminRechecks = 2
	// registryAdminIssueAttempts is how often a one-time password is asked
	// for before the stage stops.
	registryAdminIssueAttempts = 3
	// registryAdminReissues is how often a run obtains another one-time
	// password after something else replaced the one it held. One
	// synchronisation of the lab replaces the password at two of its steps,
	// and a retry of it once more; five leaves room for that and for two
	// more. Each re-issue waits for the lab's running jobs within the
	// stage's bound.
	registryAdminReissues = 5
)

// registryAdminError is a failure to obtain the registry admin account that
// waiting does not repair; the stage stops on it at once.
type registryAdminError struct{ err error }

func (e *registryAdminError) Error() string { return e.err.Error() }
func (e *registryAdminError) Unwrap() error { return e.err }

// inContext returns err as the error the command reports, with what the run
// was doing in front; the exit status and the name of err stay.
func inContext(what string, err error) error {
	name := "registry-admin"
	var ee *exitError
	if errors.As(err, &ee) {
		name = ee.name
	}
	return &exitError{code: exitCode(err), name: name, msg: what + ": " + err.Error()}
}

// andThen returns err with a failure that followed it. The command reports
// both and keeps the exit status of the first.
func andThen(err, then error) error {
	switch {
	case then == nil:
		return err
	case err == nil:
		return then
	}
	name := "apply-failed"
	var ee *exitError
	if errors.As(err, &ee) {
		name = ee.name
	}
	return &exitError{code: exitCode(err), name: name, msg: err.Error() + "; then: " + then.Error()}
}

// pause waits for d or the end of ctx and reports whether ctx still runs.
func pause(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// registryAdmin is the registry admin account of one run of stage 3.
//
// During the first installation the registry accepts the password the
// deployer generated (the install-time password), and the run uses it. The
// installation ends by rotating that password to one nobody holds, so a
// later run finds it refused. That run then obtains a one-time password the
// way the break-glass command does, raises the break-glass alert of its own
// use as an expected one, and has the password rotated when the use ends.
// The one-time password stays in this process's memory only.
//
// The lab replaces the same password on its own (scheduled jobs, the hooks
// of a synchronisation). While the run holds a one-time password the
// scheduled ones are suspended, the run's own jobs wait for a running one,
// and a password that was replaced all the same is issued again, a bounded
// number of times.
type registryAdmin struct {
	// installTime reads the install-time password.
	installTime func(ctx context.Context) (string, error)
	// accepted reports whether the registry accepts a password of admin.
	accepted func(ctx context.Context, password string) (bool, error)
	// ready reports whether the lab has the on-demand jobs of the one-time
	// path. False means a first installation, which waits for the registry
	// as before; an error means that the lab has only a part of them. Nil
	// means ready.
	ready func(ctx context.Context) (bool, error)
	// issue returns a one-time password; rotate replaces it.
	issue  func(ctx context.Context) (string, error)
	rotate func(ctx context.Context) error
	// makeRoom, when set, makes sure before each of the two jobs above that
	// the job can record its admin session with the password's entry in the
	// secret store.
	makeRoom func(ctx context.Context) error
	// writers are the lab's own jobs that replace the password; nil leaves
	// them alone.
	writers *adminWriters
	// alerts stores the alert; newAlert returns the alert of this run's use.
	alerts   func(ctx context.Context) (audit.Alerts, error)
	newAlert func() audit.Alert
	// audited records an action of the run with its result.
	audited func(action, result string)
	now     func() time.Time
	// wait is the pause before a refusal is asked again and before an issue
	// is tried again.
	wait time.Duration
	log  *slog.Logger

	mu sync.Mutex
	// installAccepted is set once the registry accepted the install-time
	// password.
	installAccepted bool
	// entered is set while the run is on the one-time path: the schedules
	// may be suspended and a rotation may be owed.
	entered bool
	oneTime string
	// owed is set once an issue job ran: the password it set, handed over
	// or not, is rotated when the use ends.
	owed     bool
	reissues int
	alert    *audit.Alert
	// stopped is why the account is no longer available in this run.
	stopped error
}

// credentials returns the account for one request to the registry.
func (a *registryAdmin) credentials(ctx context.Context) (string, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.stopped != nil:
		return "", "", a.stopped
	case a.oneTime != "":
		return registryAdminUser, a.oneTime, nil
	}
	pw, err := a.installTime(ctx)
	if err != nil || a.installAccepted {
		return registryAdminUser, pw, err
	}
	ok, err := a.accepted(ctx, pw)
	if err != nil {
		// The registry does not answer yet (it is starting): the caller's
		// request says so, and the next one asks again.
		return registryAdminUser, pw, nil
	}
	if ok {
		a.installAccepted = true
		return registryAdminUser, pw, nil
	}
	// Refused. Without the on-demand jobs this is a first installation: the
	// caller keeps waiting for the registry.
	if a.ready != nil {
		ready, err := a.ready(ctx)
		if err != nil {
			a.stopped = &registryAdminError{err: inContext("the registry refuses the install-time admin password, and the lab cannot issue a one-time admin password", err)}
			return "", "", a.stopped
		}
		if !ready {
			return registryAdminUser, pw, nil
		}
	}
	// A registry that restarts may refuse once: only a repeated refusal
	// decides.
	for i := 0; i < registryAdminRechecks; i++ {
		if !pause(ctx, a.wait) {
			return registryAdminUser, pw, nil
		}
		ok, err := a.accepted(ctx, pw)
		if err != nil {
			return registryAdminUser, pw, nil
		}
		if ok {
			a.installAccepted = true
			return registryAdminUser, pw, nil
		}
	}
	if err := a.open(ctx); err != nil {
		a.stopped = &registryAdminError{err: err}
		return "", "", a.stopped
	}
	return registryAdminUser, a.oneTime, nil
}

// open suspends the lab's scheduled jobs that replace the password, issues
// the one-time password and raises the alert of its use. Whatever fails,
// the schedules are resumed, and a password that an issue job set is
// rotated, used or not.
func (a *registryAdmin) open(ctx context.Context) error {
	a.entered = true
	if a.writers != nil {
		if err := a.writers.suspend(ctx); err != nil {
			err = inContext("suspend the lab's scheduled jobs that replace the registry admin password", err)
			return andThen(err, a.end(ctx))
		}
		if a.log != nil {
			a.log.Info("suspended the lab's scheduled jobs that replace the registry admin password until this run has rotated it")
		}
	}
	if err := a.obtain(ctx); err != nil {
		err = inContext("the registry refuses the install-time admin password, and no one-time admin password could be issued", err)
		return andThen(err, a.end(ctx))
	}
	al := a.newAlert()
	store, err := a.alerts(ctx)
	if err == nil {
		err = store.Raise(ctx, al)
	}
	if err != nil {
		err = fmt.Errorf("raise the break-glass alert of the deployer's use of the one-time registry admin password: %w", err)
		return andThen(err, a.end(ctx))
	}
	a.alert = &al
	if a.log != nil {
		a.log.Info("the registry no longer accepts its install-time admin password (it is rotated after the installation); issued a one-time admin password for this run, to be rotated when the run has configured the registry and promoted the images", "alert", al.ID)
	}
	return nil
}

// obtain issues a one-time password, trying a failed issue again a bounded
// number of times. Each issue job starts only when no job of the lab that
// replaces the same password is running.
func (a *registryAdmin) obtain(ctx context.Context) error {
	var err error
	for attempt := 1; attempt <= registryAdminIssueAttempts; attempt++ {
		if attempt > 1 && !pause(ctx, a.wait) {
			break
		}
		if a.writers != nil {
			if err = a.writers.quiet(ctx); err != nil {
				break
			}
		}
		a.roomForSession(ctx)
		var pw string
		if pw, err = a.issue(ctx); err == nil {
			a.oneTime, a.owed = pw, true
			a.audited(actionRegistryAdminIssue, audit.ResultSuccess)
			return nil
		}
		var ie *issueError
		if !errors.As(err, &ie) || ie.started {
			a.owed = true
		}
		if ie != nil && ie.permanent {
			break
		}
	}
	a.audited(actionRegistryAdminIssue, audit.ResultFailure)
	return err
}

// roomForSession makes room for the admin session of the job the run is
// about to start. A failure is reported and the job starts all the same: it
// tells itself whether it could record its session.
func (a *registryAdmin) roomForSession(ctx context.Context) {
	if a.makeRoom == nil {
		return
	}
	if err := a.makeRoom(ctx); err != nil && a.log != nil {
		a.log.Warn("could not check that the registry admin password's entry in the secret store has room for another admin session; a job of the lab that signs in to the registry may fail", "error", err.Error())
	}
}

// refused is told that the registry answered 401 to a password credentials
// returned. It reports whether the request is to be sent again. A one-time
// password that the registry refuses was replaced by a job of the lab: the
// run obtains another, a bounded number of times.
func (a *registryAdmin) refused(ctx context.Context, password string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.stopped != nil:
		return false, a.stopped
	case a.oneTime == "":
		// The install-time password: the caller's wait handles it.
		return false, nil
	case password != a.oneTime:
		// Already replaced by an earlier request of this run.
		return true, nil
	}
	// A registry that restarts may refuse once.
	if pause(ctx, a.wait) {
		if ok, err := a.accepted(ctx, password); err == nil && ok {
			return true, nil
		}
	}
	if a.reissues >= registryAdminReissues {
		a.stopped = &registryAdminError{err: &exitError{code: exitEnvironment, name: "registry-admin-replaced",
			msg: fmt.Sprintf("the one-time registry admin password was replaced %d times during this run's use: a job of the lab keeps replacing it; see the jobs in %s, then run apply again", a.reissues+1, handshakeNamespace)}}
		return false, a.stopped
	}
	a.reissues++
	if a.log != nil {
		a.log.Warn("the one-time registry admin password was replaced during this run's use (a job of the lab that signs in to the registry replaces it when it ends); issuing another", "reissue", a.reissues, "of", registryAdminReissues)
	}
	if err := a.obtain(ctx); err != nil {
		a.oneTime = ""
		a.stopped = &registryAdminError{err: inContext("the one-time registry admin password was replaced during this run's use, and no other could be issued", err)}
		return false, a.stopped
	}
	return true, nil
}

// close ends the run's use of the account: a one-time password is rotated,
// the schedules are resumed, and the account is not available to the run
// afterwards.
func (a *registryAdmin) close(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.end(ctx)
}

func (a *registryAdmin) end(ctx context.Context) error {
	if !a.entered {
		return nil
	}
	a.entered = false
	a.oneTime = ""
	if a.stopped == nil {
		a.stopped = &registryAdminError{err: errors.New("this run's one-time registry admin password is already rotated")}
	}
	// An interrupted run still rotates and resumes.
	ctx = context.WithoutCancel(ctx)
	var err error
	if a.owed {
		a.owed = false
		err = a.rotateOwed(ctx)
	}
	if a.writers != nil {
		if rerr := a.writers.resume(ctx); rerr != nil {
			err = andThen(err, inContext("resume the lab's scheduled jobs that replace the registry admin password (run apply again to resume them)", rerr))
		} else if a.log != nil {
			a.log.Info("resumed the lab's scheduled jobs that replace the registry admin password")
		}
	}
	return err
}

// rotateOwed has the password rotated that an issue job of this run set.
func (a *registryAdmin) rotateOwed(ctx context.Context) error {
	if a.writers != nil {
		// The rotation is not skipped for a job that does not end.
		if err := a.writers.quiet(ctx); err != nil && a.log != nil {
			a.log.Warn("rotating the registry admin password although a job of the lab that replaces it is still running", "error", err.Error())
		}
	}
	a.roomForSession(ctx)
	if err := a.rotate(ctx); err != nil {
		a.audited(actionRegistryAdminRotation, audit.ResultFailure)
		if a.alert != nil {
			a.alert.MarkRotationFailed()
			if store, serr := a.alerts(ctx); serr == nil {
				_ = store.Update(ctx, *a.alert)
			}
		}
		return inContext("rotate the registry admin password after the deployer's use", err)
	}
	a.audited(actionRegistryAdminRotation, audit.ResultSuccess)
	if a.log != nil {
		a.log.Info("rotated the registry admin password after this run's use; nobody holds it")
	}
	if err := a.settle(ctx); err != nil && a.log != nil {
		a.log.Warn("the registry admin password is rotated, but an alert of an earlier failed rotation could not be updated", "error", err.Error())
	}
	return nil
}

// settle records the rotation on the registry admin's alerts whose own
// rotation failed: the password they stand for is replaced now. The lab's
// rotation job records it on the pending ones only.
func (a *registryAdmin) settle(ctx context.Context) error {
	store, err := a.alerts(ctx)
	if err != nil {
		return err
	}
	all, err := store.List(ctx)
	if err != nil {
		return err
	}
	for _, al := range all {
		if al.Account != audit.AccountHarborAdmin || al.Rotation.Status != audit.RotationFailed {
			continue
		}
		al.MarkRotated(a.now())
		if err := store.Update(ctx, al); err != nil {
			return err
		}
	}
	return nil
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
)

// Where the handshake's on-demand jobs and their hand-over Secrets live.
const (
	handshakeNamespace = "officina-handshake"
	handshakeJobs      = "officina-handshake-jobs"
	// handoverComponent labels the one-time Secrets the issue jobs write.
	handoverComponent = "break-glass-handover"
	componentLabel    = "app.kubernetes.io/component"
	// startedByLabel marks a job the deployer started, with its run, so
	// that a later run recognises what a killed one left.
	startedByLabel    = "officina-sdv.github.io/started-by-run"
	breakGlassTimeout = 10 * time.Minute
)

// Variables only for tests.
var (
	breakGlassPoll = 2 * time.Second
	// jobGoneTimeout bounds the wait for a deleted job and its pods.
	jobGoneTimeout = 2 * time.Minute
)

// runBreakGlass returns the break-glass command of an account: it starts
// the handshake's issue job with the name of a one-time Secret, reads the
// issued password from that Secret, deletes the Secret and the job, and
// shows the password once on the terminal (standard error). The password
// is never on standard output, in a log, in the audit event or in a file.
func runBreakGlass(account string) command {
	return func(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
		if g.unverifiedIdentity && account != "keycloak" {
			return &exitError{code: exitNotAuthorised, name: "unverified-identity-refused",
				msg: "break-glass " + account + " needs a verified officina-admin; --unverified-identity is accepted for break-glass keycloak only"}
		}
		s, err := startSession(ctx, d, g, self, "break-glass")
		if err != nil {
			return err
		}
		return asExit(s.withLock(ctx, func(ctx context.Context) error {
			err := s.issueBreakGlass(ctx, account)
			result := audit.ResultSuccess
			if err != nil {
				result = audit.ResultFailure
			}
			ev := s.run.Action(s.d.now(), "deployer.break-glass", result, nil)
			ev.What.Target = account
			s.events = append(s.events, ev)
			return err
		}), "break-glass-failed")
	}
}

func (s *session) issueBreakGlass(ctx context.Context, account string) error {
	if s.fresh() {
		return &exitError{code: exitEnvironment, name: "no-cluster", msg: "the lab has no cluster yet"}
	}
	pw, err := issueOneTimePassword(ctx, s.kube, account, s.runID, 1)
	if err != nil {
		// An issue job that ran may have set a password nobody received.
		var ie *issueError
		if errors.As(err, &ie) && ie.started {
			err = andThen(err, rotateBreakGlass(context.WithoutCancel(ctx), s.kube, account, s.runID))
		}
		return err
	}
	_, err = fmt.Fprintf(s.d.stderr, "\nbreak-glass password of %s, valid for one sign-in (shown once):\n%s\n\n", account, pw)
	return err
}

// handshakeJobKind names one of the handshake's on-demand jobs in errors.
type handshakeJobKind struct {
	// slug prefixes the error names; label is the job in a sentence.
	slug, label string
}

var (
	issueJob    = handshakeJobKind{slug: "issue-job", label: "break-glass issue job"}
	rotationJob = handshakeJobKind{slug: "rotation-job", label: "break-glass password rotation job"}
)

// rotationJobs are the on-demand jobs that replace each account's password.
var rotationJobs = map[string]string{
	"harbor":   "rotate-harbor-admin",
	"keycloak": "rotate-keycloak-break-glass",
}

func issueManifest(account string) string { return "break-glass-issue-" + account + ".yaml" }

func rotationManifest(account string) string { return rotationJobs[account] + ".yaml" }

// issueError is a failed issue of a one-time password.
type issueError struct {
	err error
	// started reports that the issue job was created: it may have set a
	// password, so a rotation is owed.
	started bool
	// permanent reports that trying again cannot help.
	permanent bool
}

func (e *issueError) Error() string { return e.err.Error() }
func (e *issueError) Unwrap() error { return e.err }

// handshakeManifests reads the handshake's on-demand job manifests; found
// is false while the lab does not have them yet.
func handshakeManifests(ctx context.Context, kube kubernetes.Interface) (data map[string]string, found bool, err error) {
	cm, err := kube.CoreV1().ConfigMaps(handshakeNamespace).Get(ctx, handshakeJobs, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return cm.Data, true, nil
}

// handshakeJob reads one of the handshake's on-demand job manifests and
// gives it a fixed name and further arguments.
func handshakeJob(ctx context.Context, kube kubernetes.Interface, kind handshakeJobKind, key, name string, args ...string) (*batchv1.Job, error) {
	data, found, err := handshakeManifests(ctx, kube)
	if err != nil || !found {
		if err == nil {
			err = errors.New("ConfigMap " + handshakeNamespace + "/" + handshakeJobs + " not found")
		}
		return nil, &exitError{code: exitEnvironment, name: kind.slug + "-missing", msg: "the handshake's job manifests: " + err.Error()}
	}
	var job batchv1.Job
	if err := yaml.Unmarshal([]byte(data[key]), &job); err != nil || len(job.Spec.Template.Spec.Containers) == 0 {
		return nil, &exitError{code: exitEnvironment, name: kind.slug + "-missing", msg: "no " + kind.label + " (" + key + ") in " + handshakeJobs}
	}
	job.GenerateName, job.Name, job.Namespace = "", name, handshakeNamespace
	c := &job.Spec.Template.Spec.Containers[0]
	c.Args = append(c.Args, args...)
	return &job, nil
}

// startedBy marks a job as started by a run of the deployer.
func startedBy(job *batchv1.Job, runID string) *batchv1.Job {
	if job.Labels == nil {
		job.Labels = map[string]string{}
	}
	job.Labels[startedByLabel] = runID
	return job
}

// requireBreakGlassManifests fails unless the lab holds both on-demand jobs
// of an account: the one that issues its password and the one that replaces
// it afterwards.
func requireBreakGlassManifests(ctx context.Context, kube kubernetes.Interface, account string) error {
	if _, err := handshakeJob(ctx, kube, issueJob, issueManifest(account), "check"); err != nil {
		return err
	}
	_, err := handshakeJob(ctx, kube, rotationJob, rotationManifest(account), "check")
	return err
}

// removeJob deletes an on-demand job with its pods and waits until it is
// gone, whatever happened to the caller's context.
func removeJob(ctx context.Context, kube kubernetes.Interface, name string) {
	ctx = context.WithoutCancel(ctx)
	jobs := kube.BatchV1().Jobs(handshakeNamespace)
	fg := metav1.DeletePropagationForeground
	// A delete that fails is asked again: the job is gone only when it is
	// no longer found, or the bound is reached.
	for deadline := time.Now().Add(jobGoneTimeout); ; time.Sleep(breakGlassPoll) {
		if err := jobs.Delete(ctx, name, metav1.DeleteOptions{PropagationPolicy: &fg}); apierrors.IsNotFound(err) {
			return
		}
		if _, err := jobs.Get(ctx, name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
			return
		}
		if !time.Now().Before(deadline) {
			return
		}
	}
}

// handoverPrefix is the name of this run's first hand-over Secret of an
// account and the prefix of its later ones.
func handoverPrefix(account, runID string) string {
	return "break-glass-" + account + "-" + strings.ToLower(runID)
}

// sweepHandovers deletes the hand-over Secrets this run's issue jobs of an
// account left behind.
func sweepHandovers(ctx context.Context, kube kubernetes.Interface, account, runID string) {
	ctx = context.WithoutCancel(ctx)
	secrets := kube.CoreV1().Secrets(handshakeNamespace)
	list, err := secrets.List(ctx, metav1.ListOptions{LabelSelector: componentLabel + "=" + handoverComponent})
	if err != nil {
		return
	}
	prefix := handoverPrefix(account, runID)
	for _, s := range list.Items {
		if s.Name == prefix || strings.HasPrefix(s.Name, prefix+"-") {
			_ = secrets.Delete(ctx, s.Name, metav1.DeleteOptions{})
		}
	}
}

// issueOneTimePassword starts the handshake's issue job of a break-glass
// account with the name of a one-time Secret, reads the issued password from
// that Secret and deletes the Secret and the job. attempt numbers the issues
// of one run. The password is returned to the caller only: it is in no log,
// error or file. An error is an *issueError.
func issueOneTimePassword(ctx context.Context, kube kubernetes.Interface, account, runID string, attempt int) (string, error) {
	name := handoverPrefix(account, runID)
	if attempt > 1 {
		name = fmt.Sprintf("%s-%d", name, attempt)
	}
	// Both jobs must be there: a password that cannot be replaced afterwards
	// is not issued.
	if err := requireBreakGlassManifests(ctx, kube, account); err != nil {
		return "", &issueError{err: err, permanent: true}
	}
	job, err := handshakeJob(ctx, kube, issueJob, issueManifest(account), name, "--handover-secret="+name)
	if err != nil {
		return "", &issueError{err: err, permanent: true}
	}
	jobs := kube.BatchV1().Jobs(handshakeNamespace)
	secrets := kube.CoreV1().Secrets(handshakeNamespace)
	// The job goes first, so that it cannot write its Secret after the
	// Secret was removed; then the Secret and whatever this run left.
	defer func() {
		removeJob(ctx, kube, name)
		_ = secrets.Delete(context.WithoutCancel(ctx), name, metav1.DeleteOptions{})
		sweepHandovers(ctx, kube, account, runID)
	}()
	if _, err := jobs.Create(ctx, startedBy(job, runID), metav1.CreateOptions{}); err != nil {
		return "", &issueError{err: &exitError{code: exitEnvironment, name: "issue-job-not-started", msg: err.Error()}}
	}
	started := func(err error) error { return &issueError{err: err, started: true} }
	if err := waitJob(ctx, jobs, name, issueJob); err != nil {
		return "", started(err)
	}
	sec, err := secrets.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return "", started(&exitError{code: exitInternal, name: "no-handover", msg: "the issue job handed no password over"})
		}
		return "", started(&exitError{code: exitEnvironment, name: "no-handover", msg: "read the hand-over Secret: " + err.Error()})
	}
	pw := string(sec.Data["password"])
	// Read and deleted at once.
	if err := secrets.Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return "", started(&exitError{code: exitEnvironment, name: "handover-not-deleted", msg: "delete the hand-over Secret: " + err.Error()})
	}
	if pw == "" {
		return "", started(&exitError{code: exitInternal, name: "no-handover", msg: "the hand-over Secret holds no password"})
	}
	return pw, nil
}

// rotateBreakGlass starts the handshake's job that replaces an account's
// password with one nobody holds, as after an emergency sign-in, and waits
// for it. The job also records the rotation on the account's alerts.
func rotateBreakGlass(ctx context.Context, kube kubernetes.Interface, account, runID string) error {
	name := rotationJobs[account] + "-" + strings.ToLower(runID)
	job, err := handshakeJob(ctx, kube, rotationJob, rotationManifest(account), name)
	if err != nil {
		return err
	}
	jobs := kube.BatchV1().Jobs(handshakeNamespace)
	defer removeJob(ctx, kube, name)
	if _, err := jobs.Create(ctx, startedBy(job, runID), metav1.CreateOptions{}); err != nil {
		return &exitError{code: exitEnvironment, name: "rotation-job-not-started", msg: err.Error()}
	}
	return waitJob(ctx, jobs, name, rotationJob)
}

// jobGetter reads a Job.
type jobGetter interface {
	Get(ctx context.Context, name string, opts metav1.GetOptions) (*batchv1.Job, error)
}

// waitJob waits until the job completed; a failed job is an error.
func waitJob(ctx context.Context, jobs jobGetter, name string, kind handshakeJobKind) error {
	ctx, cancel := context.WithTimeout(ctx, breakGlassTimeout)
	defer cancel()
	for {
		j, err := jobs.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return &exitError{code: exitEnvironment, name: kind.slug + "-unreadable", msg: err.Error()}
		}
		for _, c := range j.Status.Conditions {
			if c.Status != corev1.ConditionTrue {
				continue
			}
			switch c.Type {
			case batchv1.JobComplete:
				return nil
			case batchv1.JobFailed:
				return &exitError{code: exitInternal, name: kind.slug + "-failed", msg: "the " + kind.label + " " + name + " failed"}
			}
		}
		select {
		case <-ctx.Done():
			return &exitError{code: exitEnvironment, name: kind.slug + "-timeout", msg: "the " + kind.label + " did not finish"}
		case <-time.After(breakGlassPoll):
		}
	}
}

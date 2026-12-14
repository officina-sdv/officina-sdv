// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
)

var batchJobs = schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}

// requireSchedulesRestored fails unless every scheduled job is back in the
// state it had before the run, without a mark of the deployer.
func (r *installedRegistry) requireSchedulesRestored(want string) {
	r.t.Helper()
	if state, marked := r.suspended(); state != want || marked {
		r.t.Errorf("scheduled jobs after the run: suspended %s (reconciliation, robots, secret rotation), marked %t; want %s without a mark", state, marked, want)
	}
}

// requireSuspendedDuringUse fails unless every job of the run started while
// all scheduled jobs were suspended.
func (r *installedRegistry) requireSuspendedDuringUse() {
	r.t.Helper()
	if len(r.schedules) == 0 {
		r.t.Error("no job of the run started")
	}
	for _, s := range r.schedules {
		if !strings.HasSuffix(s, ":true,true,true") {
			r.t.Errorf("a job of the run started while a scheduled job that replaces the admin password could start: %s", s)
		}
	}
}

// Something else replaces the admin password during the run's use: the run
// obtains another one-time password and repeats the refused request.
func TestStage3RegistryAdminReissuesWhenThePasswordIsReplaced(t *testing.T) {
	r := newInstalledRegistry(t)
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	r.setRegistryPassword(replacedByOthers)
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatalf("promotion after the password was replaced: %v\n%s", err, r.stderr.String())
	}
	if len(r.issues) != 2 || r.issues[0].Name == r.issues[1].Name {
		t.Fatalf("%d issue jobs, want a second one under another name", len(r.issues))
	}
	if r.harbor.pushRobots() != 1 || len(r.promoted) != 1 {
		t.Errorf("%d robots, %d promotions: the refused request was not repeated once", r.harbor.pushRobots(), len(r.promoted))
	}
	if len(r.rotates) != 1 || r.registryPassword() != rotatedAfterUse {
		t.Errorf("%d rotation jobs, want one at the end of the use", len(r.rotates))
	}
	if a := r.alerts(); len(a) != 1 || a[0].State() != audit.StateClosed {
		t.Errorf("alerts %+v, want the run's one alert, closed", a)
	}
	if got := r.auditResults(actionAdminIssue); !slices.Equal(got, []string{audit.ResultSuccess, audit.ResultSuccess}) {
		t.Errorf("audit events %s: %v", actionAdminIssue, got)
	}
	if !strings.Contains(r.stderr.String(), "replaced") {
		t.Errorf("the stage did not say that the password was replaced during its use:\n%s", r.stderr.String())
	}
	r.requireNoPassword()
}

// A password that keeps being replaced is issued again five times at most
// (one synchronisation of the lab replaces it at two of its steps, a retry
// of it once more); then the stage stops with a clear error and still
// rotates.
func TestStage3RegistryAdminReissueIsBounded(t *testing.T) {
	r := newInstalledRegistry(t)
	r.addSchedules()
	r.acceptsPerIssue = 1
	err := r.w.configureHarbor(r.ctx)
	if err == nil {
		t.Fatal("the registry was configured although every password was replaced after one request")
	}
	if msg := reported(err); !strings.Contains(msg, "replaced") || strings.Contains(msg, "timed out") {
		t.Errorf("the reported error does not say that the password kept being replaced: %q", msg)
	}
	if len(r.issues) != 6 {
		t.Errorf("%d issue jobs, want the first and five more", len(r.issues))
	}
	if len(r.rotates) != 1 || r.registryPassword() != rotatedAfterUse {
		t.Errorf("%d rotation jobs after the bounded re-issue", len(r.rotates))
	}
	r.requireSchedulesRestored("false,false,false")
	r.requireNoPassword(err)
}

// One synchronisation of the lab with a retry replaces the password three
// times during the run's use: the run gets through.
func TestStage3RegistryAdminSurvivesASynchronisationWithARetry(t *testing.T) {
	r := newInstalledRegistry(t)
	r.acceptsPerIssue, r.unstableIssues = 2, 3
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatalf("configure the registry: %v\n%s", err, r.stderr.String())
	}
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if len(r.issues) != 4 || len(r.rotates) != 1 || len(r.harbor.projects) != 2 || r.harbor.pushRobots() != 1 {
		t.Errorf("%d issue jobs (want the first and three more), %d rotations, %d projects, %d robots", len(r.issues), len(r.rotates), len(r.harbor.projects), r.harbor.pushRobots())
	}
	if a := r.alerts(); len(a) != 1 || a[0].State() != audit.StateClosed {
		t.Errorf("alerts %+v", a)
	}
	r.requireNoPassword()
}

// While the run holds the one-time password, the lab's scheduled jobs that
// replace the admin password are suspended; afterwards each is as it was,
// on every way out of the stage.
func TestStage3RegistryAdminSuspendsTheScheduledJobs(t *testing.T) {
	cases := map[string]struct {
		set func(*installedRegistry)
		// promote runs the promotion with this context; nil skips it.
		cancelled bool
		wantErr   string
	}{
		"the run succeeds":      {},
		"the issue fails":       {set: func(r *installedRegistry) { r.failIssue = true }, wantErr: "one-time"},
		"the rotation fails":    {set: func(r *installedRegistry) { r.failRotate = true }, wantErr: "rotate"},
		"the run is cancelled":  {cancelled: true, wantErr: "context canceled"},
		"the allowlist refuses": {set: func(r *installedRegistry) { r.harbor.failPath = "system/CVEAllowlist" }, wantErr: "500"},
		"the alert cannot be written": {set: func(r *installedRegistry) {
			refuse := func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("the alert store refuses the write")
			}
			r.kube.PrependReactor("create", "configmaps", refuse)
			r.kube.PrependReactor("update", "configmaps", refuse)
		}, wantErr: "alert"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newInstalledRegistry(t)
			r.addSchedules()
			// An administrator suspended the robot rotation: it stays so.
			r.suspendCronJob(robotsCronJob, nil)
			if c.set != nil {
				c.set(r)
			}
			err := r.w.configureHarbor(r.ctx)
			if err == nil {
				ctx, cancel := context.WithCancel(r.ctx)
				if c.cancelled {
					cancel()
				}
				err = r.w.promote(ctx)
				cancel()
			}
			switch {
			case c.wantErr == "" && err != nil:
				t.Fatalf("stage: %v", err)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Fatalf("error %v, want one about %q", err, c.wantErr)
			}
			r.requireSuspendedDuringUse()
			r.requireSchedulesRestored("false,true,false")
			if len(r.rotates) != 1 {
				t.Errorf("%d rotation jobs, want one", len(r.rotates))
			}
			r.requireNoPassword(err)
		})
	}
}

// A run that was killed left the scheduled jobs suspended with its mark: the
// next run takes them over and resumes them.
func TestStage3RegistryAdminResumesWhatAKilledRunLeftSuspended(t *testing.T) {
	r := newInstalledRegistry(t)
	r.addSchedules()
	cj, err := r.kube.BatchV1().CronJobs("officina-handshake").Get(r.ctx, reconcileCronJob, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cj.Annotations) != 0 {
		t.Fatal("the fixture marks the scheduled job")
	}
	// Learn the mark from a first run, then leave it behind as a killed run
	// would.
	var mark map[string]string
	r.kube.PrependReactor("create", "jobs", func(k8stesting.Action) (bool, runtime.Object, error) {
		if cj, err := r.kube.Tracker().Get(schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "cronjobs"}, "officina-handshake", reconcileCronJob); err == nil && mark == nil {
			mark = cj.(*batchv1.CronJob).DeepCopy().Annotations
		}
		return false, nil, nil
	})
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatal(err)
	}
	if len(mark) != 1 {
		t.Fatalf("a suspended scheduled job carries the annotations %v, want the one mark of the run", mark)
	}
	for k := range mark {
		mark[k] = "01JBQ0000000000000000KILLED"
	}
	r.suspendCronJob(reconcileCronJob, mark)

	r.w, _ = r.wiring()
	r.w.deployerToken = deployerToken
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatal(err)
	}
	r.requireSchedulesRestored("false,false,false")
}

// The run's own jobs never start while a job of the lab that replaces the
// same password is running: the hooks of a synchronisation, a scheduled
// job, a secret rotation.
func TestStage3RegistryAdminWaitsForTheLabsOwnJobs(t *testing.T) {
	t.Run("a running job ends first", func(t *testing.T) {
		for _, args := range [][]string{
			{"harbor", "--zone=lab1.example.org"},
			{"rotate-harbor-admin", "--zone=lab1.example.org"},
			{"reconcile-break-glass", "--zone=lab1.example.org"},
			{"rotate-robots", "--zone=lab1.example.org"},
			{"break-glass-issue", "--account=harbor", "--zone=lab1.example.org"},
		} {
			t.Run(args[0], func(t *testing.T) {
				r := newInstalledRegistry(t)
				r.addSchedules()
				running := handshakeJobObject("officina-handshake-"+args[0], false, args...)
				if err := r.kube.Tracker().Add(running); err != nil {
					t.Fatal(err)
				}
				// The job ends after it was seen running three times.
				var mu sync.Mutex
				seen := 0
				r.kube.PrependReactor("list", "jobs", func(k8stesting.Action) (bool, runtime.Object, error) {
					mu.Lock()
					defer mu.Unlock()
					if seen++; seen == 3 {
						r.log.add("lab-job:done")
						_ = r.kube.Tracker().Update(batchJobs, handshakeJobObject(running.Name, true, args...), "officina-handshake")
					}
					return false, nil, nil
				})
				if err := r.w.configureHarbor(r.ctx); err != nil {
					t.Fatalf("configure the registry: %v", err)
				}
				done, issue := r.log.first("lab-job:done"), r.log.first("job:issue")
				if done < 0 || issue < done {
					t.Errorf("the issue job started at %d, the lab's job ended at %d: %v", issue, done, r.log.all())
				}
				if err := r.w.promote(r.ctx); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
	t.Run("other jobs do not hold the run", func(t *testing.T) {
		r := newInstalledRegistry(t)
		// A job that failed is over.
		failedJob := handshakeJobObject("officina-handshake-rotate-harbor-admin", false, "rotate-harbor-admin")
		failedJob.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue}}
		for _, j := range []*batchv1.Job{
			handshakeJobObject("officina-handshake-sso", false, "sso", "--zone=lab1.example.org"),
			handshakeJobObject("break-glass-issue-keycloak-x", false, "break-glass-issue", "--account=keycloak"),
			handshakeJobObject("officina-handshake-harbor", true, "harbor", "--zone=lab1.example.org"),
			failedJob,
		} {
			if err := r.kube.Tracker().Add(j); err != nil {
				t.Fatal(err)
			}
		}
		// A workflow in the namespace that is not the secret rotation.
		other := &unstructured.Unstructured{}
		other.SetAPIVersion("argoproj.io/v1alpha1")
		other.SetKind("Workflow")
		other.SetNamespace("officina-handshake")
		other.SetName("some-other-workflow")
		_ = unstructured.SetNestedField(other.Object, "another-template", "spec", "workflowTemplateRef", "name")
		_ = unstructured.SetNestedField(other.Object, "Running", "status", "phase")
		if err := r.dyn.Tracker().Add(other); err != nil {
			t.Fatal(err)
		}
		if err := r.w.configureHarbor(r.ctx); err != nil {
			t.Fatalf("configure the registry: %v", err)
		}
		// The jobs of the lab are left alone.
		jobs, _ := r.kube.BatchV1().Jobs("officina-handshake").List(r.ctx, metav1.ListOptions{})
		if len(jobs.Items) != 4 {
			t.Errorf("%d jobs of the lab left, want its four", len(jobs.Items))
		}
	})
	t.Run("a secret rotation ends first", func(t *testing.T) {
		r := newInstalledRegistry(t)
		r.addSchedules()
		wf := &unstructured.Unstructured{}
		wf.SetAPIVersion("argoproj.io/v1alpha1")
		wf.SetKind("Workflow")
		wf.SetNamespace("officina-handshake")
		wf.SetName("officina-secret-rotation-1")
		_ = unstructured.SetNestedField(wf.Object, "officina-secret-rotation", "spec", "workflowTemplateRef", "name")
		_ = unstructured.SetNestedField(wf.Object, "Running", "status", "phase")
		if err := r.dyn.Tracker().Add(wf); err != nil {
			t.Fatal(err)
		}
		seen := 0
		r.dyn.PrependReactor("list", "workflows", func(k8stesting.Action) (bool, runtime.Object, error) {
			if seen++; seen == 3 {
				r.log.add("lab-job:done")
				done := wf.DeepCopy()
				_ = unstructured.SetNestedField(done.Object, "Succeeded", "status", "phase")
				_ = r.dyn.Tracker().Update(workflows, done, "officina-handshake")
			}
			return false, nil, nil
		})
		if err := r.w.configureHarbor(r.ctx); err != nil {
			t.Fatalf("configure the registry: %v", err)
		}
		if done, issue := r.log.first("lab-job:done"), r.log.first("job:issue"); done < 0 || issue < done {
			t.Errorf("the issue job started at %d, the rotation ended at %d", issue, done)
		}
	})
	t.Run("a job that does not end stops the run before the issue", func(t *testing.T) {
		r := newInstalledRegistry(t)
		r.addSchedules()
		if err := r.kube.Tracker().Add(handshakeJobObject("officina-handshake-harbor", false, "harbor")); err != nil {
			t.Fatal(err)
		}
		err := r.w.configureHarbor(r.ctx)
		if err == nil || !strings.Contains(reported(err), "officina-handshake-harbor") {
			t.Fatalf("error %v, want one that names the running job", err)
		}
		if len(r.issues) != 0 || len(r.rotates) != 0 {
			t.Errorf("%d issue and %d rotation jobs next to a running job of the lab", len(r.issues), len(r.rotates))
		}
		r.requireSchedulesRestored("false,false,false")
	})
}

// A registry that refuses once while it restarts, and an issue job that
// fails once, do not decide anything.
func TestStage3RegistryAdminToleratesATransientRefusal(t *testing.T) {
	t.Run("one 401 with the accepted install-time password", func(t *testing.T) {
		r := newInstalledRegistry(t)
		r.setRegistryPassword(r.installPassword)
		r.harbor.refuseNext = 1
		if err := r.w.configureHarbor(r.ctx); err != nil {
			t.Fatal(err)
		}
		if len(r.issues) != 0 || len(r.alerts()) != 0 {
			t.Errorf("%d issue jobs and %d alerts after one refusal of an accepted password", len(r.issues), len(r.alerts()))
		}
	})
	t.Run("one failed issue job", func(t *testing.T) {
		r := newInstalledRegistry(t)
		r.failIssues = 1
		if err := r.w.configureHarbor(r.ctx); err != nil {
			t.Fatalf("configure the registry: %v", err)
		}
		if err := r.w.promote(r.ctx); err != nil {
			t.Fatal(err)
		}
		if len(r.issues) != 2 || len(r.rotates) != 1 {
			t.Errorf("%d issue and %d rotation jobs, want a second issue and one rotation", len(r.issues), len(r.rotates))
		}
		if got := r.auditResults(actionAdminIssue); !slices.Equal(got, []string{audit.ResultSuccess}) {
			t.Errorf("audit events %s: %v", actionAdminIssue, got)
		}
		r.requireNoPassword()
	})
}

// During a first installation the lab has no on-demand jobs yet: a refusal
// is waited out as before, never answered with a one-time password. A lab
// that has them, but not both, stops before it issues.
func TestStage3RegistryAdminNeedsBothJobManifests(t *testing.T) {
	t.Run("no manifests yet", func(t *testing.T) {
		r := newInstalledRegistry(t)
		if err := r.kube.CoreV1().ConfigMaps("officina-handshake").Delete(r.ctx, "officina-handshake-jobs", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		err := r.w.configureHarbor(r.ctx)
		if err == nil || !strings.Contains(err.Error(), "timed out") || !strings.Contains(err.Error(), "401") {
			t.Fatalf("error %v, want the wait for the registry to time out on 401", err)
		}
		if len(r.issues) != 0 || len(r.alerts()) != 0 || len(r.auditResults(actionAdminIssue)) != 0 {
			t.Errorf("%d issue jobs, %d alerts on a lab without the on-demand jobs", len(r.issues), len(r.alerts()))
		}
		// Once the registry accepts the password, the same run goes on.
		r.setRegistryPassword(r.installPassword)
		if err := r.w.configureHarbor(r.ctx); err != nil {
			t.Fatal(err)
		}
	})
	for _, missing := range []string{"break-glass-issue-harbor.yaml", "rotate-harbor-admin.yaml"} {
		t.Run("without "+missing, func(t *testing.T) {
			r := newInstalledRegistry(t)
			r.addSchedules()
			cm, err := r.kube.CoreV1().ConfigMaps("officina-handshake").Get(r.ctx, "officina-handshake-jobs", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			delete(cm.Data, missing)
			if _, err := r.kube.CoreV1().ConfigMaps("officina-handshake").Update(r.ctx, cm, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			err = r.w.configureHarbor(r.ctx)
			if err == nil || !strings.Contains(reported(err), missing) || strings.Contains(reported(err), "timed out") {
				t.Fatalf("error %v, want one that names %s at once", err, missing)
			}
			if len(r.issues) != 0 || len(r.rotates) != 0 {
				t.Errorf("%d issue and %d rotation jobs", len(r.issues), len(r.rotates))
			}
			r.requireSchedulesRestored("false,false,false")
		})
	}
}

// A hand-over Secret of this run that an issue job wrote late is removed
// with the run; Secrets of others are not.
func TestStage3RegistryAdminSweepsItsHandOverSecrets(t *testing.T) {
	r := newInstalledRegistry(t)
	handover := map[string]string{"app.kubernetes.io/component": "break-glass-handover", "app.kubernetes.io/name": "officina-handshake"}
	own := "break-glass-harbor-" + strings.ToLower(s3RunID) + "-9"
	for name, labels := range map[string]map[string]string{
		own:                          handover,
		"break-glass-harbor-01other": handover,
		"officina-admin-rotation.service-account-token": nil,
	} {
		if err := r.kube.Tracker().Add(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "officina-handshake", Labels: labels},
			Data: map[string][]byte{"password": []byte("not-this-runs")}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	left, _ := r.kube.CoreV1().Secrets("officina-handshake").List(r.ctx, metav1.ListOptions{})
	var names []string
	for _, s := range left.Items {
		names = append(names, s.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"break-glass-harbor-01other", "officina-admin-rotation.service-account-token"}) {
		t.Errorf("Secrets left %v: want this run's hand-over gone and the others kept", names)
	}
}

// The job goes before its one-time Secret, so that a job still running
// cannot write the Secret after it was removed.
func TestStage3RegistryAdminDeletesTheJobBeforeItsSecret(t *testing.T) {
	r := newInstalledRegistry(t)
	r.kube.PrependReactor("delete", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == "officina-handshake" {
			d := a.(k8stesting.DeleteAction)
			policy := ""
			if p := d.GetDeleteOptions().PropagationPolicy; p != nil {
				policy = string(*p)
			}
			r.log.add("delete:" + a.GetResource().Resource + ":" + policy)
		}
		return false, nil, nil
	})
	// The Secret cannot be read: the clean-up alone removes it.
	r.kube.PrependReactor("get", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() != "officina-handshake" {
			return false, nil, nil
		}
		return true, nil, errors.New("the API server does not answer")
	})
	if err := r.w.configureHarbor(r.ctx); err == nil {
		t.Fatal("an unreadable hand-over passed")
	}
	job, secret := r.log.first("delete:jobs:Foreground"), r.log.first("delete:secrets:")
	if job < 0 || secret < job {
		t.Errorf("the job was deleted (foreground) at %d, its Secret at %d: %v", job, secret, r.log.all())
	}
}

// Ending the use rotates even when the run's context is cancelled.
func TestRegistryAdminEndRotatesAfterCancellation(t *testing.T) {
	kube := fake.NewClientset()
	var rotateErr error
	rotated := 0
	a := &registryAdmin{
		installTime: func(context.Context) (string, error) { return "install-time", nil },
		accepted:    func(context.Context, string) (bool, error) { return false, nil },
		issue:       func(context.Context) (string, error) { return "one-time", nil },
		rotate: func(ctx context.Context) error {
			rotated++
			rotateErr = ctx.Err()
			return nil
		},
		alerts:   func(context.Context) (audit.Alerts, error) { return audit.Alerts{Kube: kube}, nil },
		newAlert: func() audit.Alert { return audit.NewAlert(audit.AccountHarborAdmin, time.Now(), true) },
		audited:  func(string, string) {},
		now:      time.Now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	if _, pw, err := a.credentials(ctx); err != nil || pw != "one-time" {
		t.Fatalf("credentials: %q %v", pw, err)
	}
	cancel()
	if err := a.close(ctx); err != nil {
		t.Fatal(err)
	}
	if rotated != 1 || rotateErr != nil {
		t.Errorf("rotation called %d times with a context that is %v", rotated, rotateErr)
	}
}

// A rotation of the registry admin settles the failed alerts of that
// account only.
func TestStage3RegistryAdminSettlesItsOwnAccountOnly(t *testing.T) {
	r := newInstalledRegistry(t)
	store := audit.Alerts{Kube: r.kube}
	at := r.sess.d.now().Add(-time.Hour)
	for _, account := range []string{audit.AccountKeycloakBreakGlass, audit.AccountHarborAdmin} {
		a := audit.NewAlert(account, at, true)
		a.MarkRotationFailed()
		if err := store.Raise(r.ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	unverified := audit.NewAlert(audit.AccountUnverifiedIdentity, at, false)
	if err := store.Raise(r.ctx, unverified); err != nil {
		t.Fatal(err)
	}
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatal(err)
	}
	for _, a := range r.alerts() {
		want := map[string]string{
			audit.AccountKeycloakBreakGlass: audit.RotationFailed,
			audit.AccountHarborAdmin:        audit.RotationDone,
			audit.AccountUnverifiedIdentity: audit.RotationNotApplicable,
		}[a.Account]
		if a.Rotation.Status != want {
			t.Errorf("alert of %s has rotation %s after a rotation of the registry admin, want %s", a.Account, a.Rotation.Status, want)
		}
	}
}

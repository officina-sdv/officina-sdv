// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const (
	killedRun      = "01JBQ0000000000000000KILLED"
	suspendedByKey = "officina-sdv.github.io/suspended-by-run"
	startedByKey   = "officina-sdv.github.io/started-by-run"
)

// killedRunLab is an installed lab on which an apply was killed while it
// held a one-time registry admin password: a scheduled job suspended with
// its mark, a hand-over Secret and an issue job left behind. The robot
// rotation was suspended by an administrator.
func newKilledRunLab(t *testing.T) *breakGlassLab {
	t.Helper()
	repoLayout(t)
	b := newBreakGlassLab(t)
	yes := true
	handover := map[string]string{"app.kubernetes.io/component": "break-glass-handover", "app.kubernetes.io/name": "officina-handshake"}
	objects := []any{
		&batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: reconcileCronJob, Namespace: "officina-handshake",
			Annotations: map[string]string{suspendedByKey: killedRun}}, Spec: batchv1.CronJobSpec{Suspend: &yes}},
		&batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: robotsCronJob, Namespace: "officina-handshake"}, Spec: batchv1.CronJobSpec{Suspend: &yes}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "break-glass-harbor-" + strings.ToLower(killedRun), Namespace: "officina-handshake", Labels: handover},
			Data: map[string][]byte{"password": []byte(issuedPassword)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "officina-admin-rotation.service-account-token", Namespace: "officina-handshake"}},
		killedRunJob("break-glass-harbor-"+strings.ToLower(killedRun), "break-glass-issue", "--account=harbor"),
		handshakeJobObject("officina-handshake-sso", true, "sso"),
	}
	for _, o := range objects {
		var err error
		switch o := o.(type) {
		case *batchv1.CronJob:
			err = b.kube.Tracker().Add(o)
		case *corev1.Secret:
			err = b.kube.Tracker().Add(o)
		case *batchv1.Job:
			err = b.kube.Tracker().Add(o)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	b.kube.ClearActions()
	return b
}

// killedRunJob is a job a killed run of the deployer started.
func killedRunJob(name string, args ...string) *batchv1.Job {
	j := handshakeJobObject(name, true, args...)
	j.Labels = map[string]string{startedByKey: killedRun}
	return j
}

func (b *breakGlassLab) cronJobSuspended(name string) (suspended, marked bool) {
	b.t.Helper()
	cj, err := b.kube.BatchV1().CronJobs("officina-handshake").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		b.t.Fatal(err)
	}
	_, marked = cj.Annotations[suspendedByKey]
	return cj.Spec.Suspend != nil && *cj.Spec.Suspend, marked
}

// plan reports what a killed run left behind and changes nothing.
func TestPlanListsWhatAKilledRunLeft(t *testing.T) {
	b := newKilledRunLab(t)
	r := b.run("plan", "--output", "json")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	found := ""
	for _, w := range planJSON(t, r).Warnings {
		if w.Name == "registry-admin.interrupted" {
			found = w.Message
		}
	}
	for _, want := range []string{reconcileCronJob, killedRun, "apply"} {
		if !strings.Contains(found, want) {
			t.Errorf("warning %q does not name %s", found, want)
		}
	}
	if strings.Contains(found, robotsCronJob) {
		t.Errorf("warning %q names a scheduled job an administrator suspended", found)
	}
	for _, a := range b.kubeWrites() {
		if !isLockWrite(a) {
			t.Errorf("plan wrote %s", describe(a))
		}
	}
	if s, marked := b.cronJobSuspended(reconcileCronJob); !s || !marked {
		t.Error("plan resumed the scheduled job")
	}
	if strings.Contains(r.stdout+r.stderr, issuedPassword) {
		t.Error("the left password is in the output")
	}

	// A lab that nothing was left on has no such warning.
	clean := newBreakGlassLab(t)
	for _, w := range planJSON(t, clean.run("plan", "--output", "json")).Warnings {
		if w.Name == "registry-admin.interrupted" {
			t.Errorf("warning on a clean lab: %s", w.Message)
		}
	}
}

// recoveryStage records what stage 1 finds when it starts.
type recoveryStage struct {
	b        *breakGlassLab
	resumed  *bool
	rotation *int
}

func (recoveryStage) Number() int  { return 1 }
func (recoveryStage) Name() string { return "stage1" }

func (s recoveryStage) Run(context.Context, *stages.RunContext) error {
	suspended, _ := s.b.cronJobSuspended(reconcileCronJob)
	*s.resumed = !suspended
	*s.rotation = len(s.b.jobs)
	return nil
}

// apply recovers before its first stage: it has the password rotated that
// the killed run may have issued, resumes the schedules that run suspended
// and removes what it left, whether or not this run reaches the registry.
func TestApplyRecoversWhatAKilledRunLeft(t *testing.T) {
	for name, failRotation := range map[string]bool{"the rotation works": false, "the rotation fails": true} {
		t.Run(name, func(t *testing.T) {
			b := newKilledRunLab(t)
			b.fail = failRotation
			var resumed bool
			var jobsAtStage1 int
			first := recoveryStage{b: b, resumed: &resumed, rotation: &jobsAtStage1}
			r := b.runApply(append([]stages.Stage{first}, fakeStages(&stageLog{}, 2, 3, 4, 5)...))
			if r.code != exitOK {
				t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
			}
			if !resumed || jobsAtStage1 != 1 {
				t.Errorf("at the start of stage 1: scheduled job resumed %t, %d jobs started; want the recovery done before the first stage", resumed, jobsAtStage1)
			}
			if len(b.jobs) != 1 || b.jobs[0].Spec.Template.Spec.Containers[0].Args[0] != "rotate-harbor-admin" {
				t.Fatalf("%d jobs, want the one rotation of the registry admin", len(b.jobs))
			}
			if s, marked := b.cronJobSuspended(reconcileCronJob); s || marked {
				t.Errorf("the killed run's scheduled job: suspended %t, marked %t", s, marked)
			}
			if s, marked := b.cronJobSuspended(robotsCronJob); !s || marked {
				t.Errorf("the administrator's suspension: suspended %t, marked %t", s, marked)
			}
			secrets, _ := b.kube.CoreV1().Secrets("officina-handshake").List(context.Background(), metav1.ListOptions{})
			if len(secrets.Items) != 1 || secrets.Items[0].Name != "officina-admin-rotation.service-account-token" {
				t.Errorf("%d Secrets left, want only the lab's own", len(secrets.Items))
			}
			jobs := b.kube.BatchV1().Jobs("officina-handshake")
			if _, err := jobs.Get(context.Background(), "break-glass-harbor-"+strings.ToLower(killedRun), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
				t.Errorf("the killed run's issue job is still there: %v", err)
			}
			if _, err := jobs.Get(context.Background(), "officina-handshake-sso", metav1.GetOptions{}); err != nil {
				t.Errorf("a job of the lab was removed: %v", err)
			}
			if !strings.Contains(r.stderr, killedRun) {
				t.Errorf("apply did not say what it recovered:\n%s", r.stderr)
			}
			if failRotation && !strings.Contains(r.stderr, "could not be rotated") {
				t.Errorf("apply did not say that the rotation failed:\n%s", r.stderr)
			}
			if strings.Contains(r.stdout+r.stderr, issuedPassword) {
				t.Error("the left password is in the output")
			}
		})
	}
}

// An apply on a lab where nothing was left starts no job and changes no
// schedule.
func TestApplyRecoversNothingOnACleanLab(t *testing.T) {
	repoLayout(t)
	b := newBreakGlassLab(t)
	no := false
	if err := b.kube.Tracker().Add(&batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: reconcileCronJob, Namespace: "officina-handshake"}, Spec: batchv1.CronJobSpec{Suspend: &no}}); err != nil {
		t.Fatal(err)
	}
	b.kube.ClearActions()
	log := &stageLog{}
	if r := b.runApply(fakeStages(log, 1, 2, 3, 4, 5)); r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if len(b.jobs) != 0 {
		t.Errorf("%d jobs started on a clean lab", len(b.jobs))
	}
	for _, a := range b.kubeWrites() {
		if a.GetNamespace() == "officina-handshake" {
			t.Errorf("apply wrote %s", describe(a))
		}
	}
}

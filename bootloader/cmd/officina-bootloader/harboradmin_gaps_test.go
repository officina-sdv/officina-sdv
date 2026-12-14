// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// suspendRotation suspends the scheduled secret rotation, with annotations.
func (r *installedRegistry) suspendRotation(annotations map[string]string) {
	r.t.Helper()
	obj, err := r.dyn.Tracker().Get(cronWorkflows, "officina-handshake", rotationCron)
	if err != nil {
		r.t.Fatal(err)
	}
	cw := obj.(*unstructured.Unstructured).DeepCopy()
	_ = unstructured.SetNestedField(cw.Object, true, "spec", "suspend")
	cw.SetAnnotations(annotations)
	if err := r.dyn.Tracker().Update(cronWorkflows, cw, "officina-handshake"); err != nil {
		r.t.Fatal(err)
	}
}

// A suspension that fails half-way resumes what it had already suspended.
func TestStage3RegistryAdminFailedSuspensionResumes(t *testing.T) {
	r := newInstalledRegistry(t)
	r.addSchedules()
	r.kube.PrependReactor("patch", "cronjobs", func(a k8stesting.Action) (bool, runtime.Object, error) {
		p := a.(k8stesting.PatchAction)
		if p.GetName() == robotsCronJob && strings.Contains(string(p.GetPatch()), `"suspend":true`) {
			return true, nil, errors.New("the API server refuses the patch")
		}
		return false, nil, nil
	})
	err := r.w.configureHarbor(r.ctx)
	if err == nil || !strings.Contains(reported(err), "suspend") {
		t.Fatalf("error %v, want the failed suspension", err)
	}
	if len(r.issues) != 0 {
		t.Errorf("%d issue jobs after a failed suspension", len(r.issues))
	}
	r.requireSchedulesRestored("false,false,false")
}

// The account itself resumes after a failed suspension, at once: it does not
// leave that to whoever ends its use later.
func TestRegistryAdminFailedSuspensionResumesAtOnce(t *testing.T) {
	no := false
	kube := fake.NewClientset(
		&batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: reconcileCronJob, Namespace: "officina-handshake"}, Spec: batchv1.CronJobSpec{Suspend: &no}},
		&batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: robotsCronJob, Namespace: "officina-handshake"}, Spec: batchv1.CronJobSpec{Suspend: &no}},
	)
	kube.PrependReactor("patch", "cronjobs", func(a k8stesting.Action) (bool, runtime.Object, error) {
		p := a.(k8stesting.PatchAction)
		if p.GetName() == robotsCronJob && strings.Contains(string(p.GetPatch()), `"suspend":true`) {
			return true, nil, errors.New("the API server refuses the patch")
		}
		return false, nil, nil
	})
	l := newAccountLab()
	l.issue = func(int) (string, error) { return "one-time", nil }
	l.a.writers = &adminWriters{kube: func(context.Context) (kubernetes.Interface, error) { return kube, nil }, runID: s3RunID}
	if _, _, err := l.a.credentials(context.Background()); err == nil || !strings.Contains(err.Error(), "suspend") {
		t.Fatalf("error %v, want the failed suspension", err)
	}
	if l.issues != 0 {
		t.Errorf("%d issues after a failed suspension", l.issues)
	}
	for _, name := range []string{reconcileCronJob, robotsCronJob} {
		cj, err := kube.BatchV1().CronJobs("officina-handshake").Get(context.Background(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if (cj.Spec.Suspend != nil && *cj.Spec.Suspend) || len(cj.Annotations) != 0 {
			t.Errorf("%s is left suspended or marked after the failed suspension", name)
		}
	}
}

// The scheduled secret rotation follows the same rule as the scheduled
// jobs: resumed only when it carries the deployer's mark.
func TestStage3RegistryAdminResumesTheSecretRotationOnlyByItsMark(t *testing.T) {
	for name, c := range map[string]struct {
		annotations map[string]string
		want        string
	}{
		"suspended by an administrator": {nil, "false,false,true"},
		"suspended by a killed run":     {map[string]string{"officina-sdv.github.io/suspended-by-run": "01JBQ0000000000000000KILLED"}, "false,false,false"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newInstalledRegistry(t)
			r.addSchedules()
			r.suspendRotation(c.annotations)
			if err := r.w.configureHarbor(r.ctx); err != nil {
				t.Fatal(err)
			}
			if c.annotations == nil {
				if _, marked := r.suspended(); !marked {
					t.Fatal("the run marked no scheduled job at all")
				}
				obj, _ := r.dyn.Tracker().Get(cronWorkflows, "officina-handshake", rotationCron)
				if len(obj.(*unstructured.Unstructured).GetAnnotations()) != 0 {
					t.Error("the run marked a secret rotation that an administrator had suspended")
				}
			}
			if err := r.w.promote(r.ctx); err != nil {
				t.Fatal(err)
			}
			r.requireSchedulesRestored(c.want)
		})
	}
}

// The final rotation, too, waits for a job of the lab that replaces the
// same password.
func TestStage3RegistryAdminRotationWaitsForTheLabsOwnJobs(t *testing.T) {
	r := newInstalledRegistry(t)
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	// A synchronisation started its hook during the run's use.
	hook := handshakeJobObject("officina-handshake-harbor", false, "harbor")
	if err := r.kube.Tracker().Add(hook); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	seen := 0
	r.kube.PrependReactor("list", "jobs", func(k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		defer mu.Unlock()
		if seen++; seen == 3 {
			r.log.add("lab-job:done")
			_ = r.kube.Tracker().Update(batchJobs, handshakeJobObject(hook.Name, true, "harbor"), "officina-handshake")
		}
		return false, nil, nil
	})
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatal(err)
	}
	if done, rotate := r.log.first("lab-job:done"), r.log.first("job:rotate"); done < 0 || rotate < done {
		t.Errorf("the rotation job started at %d, the lab's job ended at %d: %v", rotate, done, r.log.all())
	}
}

// One refusal of the one-time password by a registry that restarts is
// checked again before another password is issued.
func TestStage3RegistryAdminChecksAgainBeforeAReissue(t *testing.T) {
	r := newInstalledRegistry(t)
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	r.harbor.mu.Lock()
	r.harbor.refuseNext = 1
	r.harbor.mu.Unlock()
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatalf("promotion after one refusal: %v", err)
	}
	if len(r.issues) != 1 || r.harbor.pushRobots() != 1 {
		t.Errorf("%d issue jobs and %d robots after one refusal of a password that is still accepted", len(r.issues), r.harbor.pushRobots())
	}
}

// The lab's on-demand jobs cannot be read: that is neither a first
// installation nor a ready lab. The stage asks three times, then stops and
// says so.
func TestStage3RegistryAdminUnreadableManifests(t *testing.T) {
	r := newInstalledRegistry(t)
	reads := 0
	r.kube.PrependReactor("get", "configmaps", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() != "officina-handshake" {
			return false, nil, nil
		}
		reads++
		return true, nil, apierrors.NewServiceUnavailable("the API server does not answer")
	})
	err := r.w.configureHarbor(r.ctx)
	if err == nil {
		t.Fatal("the registry was configured")
	}
	if msg := reported(err); !strings.Contains(msg, "on-demand jobs") || !strings.Contains(msg, "does not answer") || strings.Contains(msg, "timed out") {
		t.Errorf("reported %q, want the unreadable on-demand jobs, at once", msg)
	}
	if reads != 3 || len(r.issues) != 0 {
		t.Errorf("%d reads and %d issue jobs, want three reads and no issue", reads, len(r.issues))
	}
}

// accountLab is a registry admin account on functions only.
type accountLab struct {
	a       *registryAdmin
	issues  int
	issue   func(n int) (string, error)
	accepts map[string]bool
}

func newAccountLab() *accountLab {
	l := &accountLab{accepts: map[string]bool{}}
	kube := fake.NewClientset()
	l.a = &registryAdmin{
		installTime: func(context.Context) (string, error) { return "install-time", nil },
		accepted:    func(_ context.Context, pw string) (bool, error) { return l.accepts[pw], nil },
		issue: func(context.Context) (string, error) {
			l.issues++
			return l.issue(l.issues)
		},
		rotate:   func(context.Context) error { return nil },
		alerts:   func(context.Context) (audit.Alerts, error) { return audit.Alerts{Kube: kube}, nil },
		newAlert: func() audit.Alert { return audit.NewAlert(audit.AccountHarborAdmin, time.Now(), true) },
		audited:  func(string, string) {},
		now:      time.Now,
	}
	return l
}

// An issue that cannot succeed by trying again is not tried again.
func TestRegistryAdminDoesNotRetryAPermanentIssueError(t *testing.T) {
	l := newAccountLab()
	l.issue = func(int) (string, error) {
		return "", &issueError{err: errors.New("no issue job in the lab"), permanent: true}
	}
	if _, _, err := l.a.credentials(context.Background()); err == nil {
		t.Fatal("credentials without a password")
	}
	if l.issues != 1 {
		t.Errorf("%d issues of a permanent failure, want one", l.issues)
	}
}

// A request that was sent with a password this run has already replaced is
// sent again with the current one, without another issue.
func TestRegistryAdminResendsARequestWithAReplacedPassword(t *testing.T) {
	l := newAccountLab()
	l.issue = func(n int) (string, error) { return []string{"", "first", "second"}[n], nil }
	ctx := context.Background()
	if _, pw, err := l.a.credentials(ctx); err != nil || pw != "first" {
		t.Fatalf("credentials %q %v", pw, err)
	}
	// Two requests were in flight with the first password when the registry
	// began to refuse it.
	again, err := l.a.refused(ctx, "first")
	if !again || err != nil || l.issues != 2 {
		t.Fatalf("first refusal: again %t, %v, %d issues", again, err, l.issues)
	}
	again, err = l.a.refused(ctx, "first")
	if !again || err != nil || l.issues != 2 {
		t.Errorf("second request with the replaced password: again %t, %v, %d issues; want it sent again without another issue", again, err, l.issues)
	}
	if _, pw, _ := l.a.credentials(ctx); pw != "second" {
		t.Errorf("current password %q", pw)
	}
}

// The issue itself refuses a lab that cannot replace the password
// afterwards, whoever calls it.
func TestIssueNeedsTheRotationManifest(t *testing.T) {
	for _, account := range []string{"harbor", "keycloak"} {
		t.Run(account, func(t *testing.T) {
			kube := fake.NewClientset(&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "officina-handshake-jobs", Namespace: "officina-handshake"},
				Data:       map[string]string{"break-glass-issue-" + account + ".yaml": jobManifest(account)},
			})
			// An issue job that is started all the same never ends here.
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			_, err := issueOneTimePassword(ctx, kube, account, s3RunID, 1)
			var ie *issueError
			if !errors.As(err, &ie) || !ie.permanent || ie.started || !strings.Contains(err.Error(), rotationJobs[account]+".yaml") {
				t.Fatalf("error %v (%+v), want a permanent refusal that names the rotation manifest", err, ie)
			}
			jobs, _ := kube.BatchV1().Jobs("officina-handshake").List(context.Background(), metav1.ListOptions{})
			if len(jobs.Items) != 0 {
				t.Errorf("%d jobs created", len(jobs.Items))
			}
		})
	}
}

// The break-glass command refuses to issue a password the lab cannot
// replace afterwards.
func TestBreakGlassRefusesWithoutTheRotationManifest(t *testing.T) {
	b := newBreakGlassLab(t)
	cm, err := b.kube.CoreV1().ConfigMaps("officina-handshake").Get(context.Background(), "officina-handshake-jobs", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	delete(cm.Data, "rotate-harbor-admin.yaml")
	if _, err := b.kube.CoreV1().ConfigMaps("officina-handshake").Update(context.Background(), cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	r := b.run("break-glass", "harbor")
	if r.code == exitOK || !strings.Contains(r.stderr, "rotate-harbor-admin.yaml") || strings.Contains(r.stderr, issuedPassword) {
		t.Errorf("exit %d; stderr %s", r.code, r.stderr)
	}
	if len(b.jobs) != 0 {
		t.Errorf("%d jobs started", len(b.jobs))
	}
}

// A job that cannot be deleted at once is asked again and waited for, within
// a bound.
func TestRemoveJobWaitsAfterADeleteError(t *testing.T) {
	poll, bound := breakGlassPoll, jobGoneTimeout
	breakGlassPoll, jobGoneTimeout = time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { breakGlassPoll, jobGoneTimeout = poll, bound })

	lab := func(failures int) (*fake.Clientset, *int) {
		kube := fake.NewClientset(&batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "issue", Namespace: "officina-handshake"}})
		deletes := 0
		kube.PrependReactor("delete", "jobs", func(k8stesting.Action) (bool, runtime.Object, error) {
			if deletes++; deletes <= failures {
				return true, nil, apierrors.NewServiceUnavailable("the API server does not answer")
			}
			return false, nil, nil
		})
		return kube, &deletes
	}
	t.Run("deleted on a later attempt", func(t *testing.T) {
		kube, deletes := lab(2)
		removeJob(context.Background(), kube, "issue")
		if _, err := kube.BatchV1().Jobs("officina-handshake").Get(context.Background(), "issue", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Errorf("the job is still there after %d delete attempts: %v", *deletes, err)
		}
	})
	t.Run("bounded when it never goes", func(t *testing.T) {
		kube, deletes := lab(1 << 30)
		start := time.Now()
		removeJob(context.Background(), kube, "issue")
		if took := time.Since(start); took < 150*time.Millisecond || took > 5*time.Second {
			t.Errorf("waited %s for a job that cannot be deleted, want about the bound of 200ms", took)
		}
		if *deletes < 2 {
			t.Errorf("%d delete attempts", *deletes)
		}
	})
	t.Run("a cancelled run still removes it", func(t *testing.T) {
		kube, _ := lab(0)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		removeJob(ctx, kube, "issue")
		if _, err := kube.BatchV1().Jobs("officina-handshake").Get(context.Background(), "issue", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Errorf("the job is still there: %v", err)
		}
	})
}

// The run's certificate lasts an hour. A run that lasts longer gets a new
// one before the old one ends, so that the rotation and the resumption at
// the end are never refused for an expired certificate.
func TestClusterCredentialRenewsBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	obtains, fail := 0, false
	c := &clusterCredential{
		runID: s3RunID,
		now:   func() time.Time { return now },
		obtain: func(context.Context) (*identity.Credential, error) {
			if fail {
				return nil, errors.New("the signer does not answer")
			}
			obtains++
			return &identity.Credential{Kubeconfig: "kubeconfig-" + strings.Repeat("i", obtains), NotAfter: now.Add(time.Hour)}, nil
		},
		connect: func(*identity.Credential) (kubernetes.Interface, error) { return fake.NewClientset(), nil },
	}
	ctx := context.Background()
	first, err := c.client(ctx)
	if err != nil || obtains != 1 {
		t.Fatalf("first client: %v, %d certificates", err, obtains)
	}
	now = now.Add(30 * time.Minute)
	if k, err := c.client(ctx); err != nil || k != first || obtains != 1 {
		t.Errorf("after 30 minutes: %v, same client %t, %d certificates", err, k == first, obtains)
	}
	now = now.Add(22 * time.Minute)
	second, err := c.client(ctx)
	if err != nil || second == first || obtains != 2 {
		t.Fatalf("after 52 minutes: %v, new client %t, %d certificates; want a renewed certificate", err, second != first, obtains)
	}
	if kc := c.kubeconfig(ctx); kc != "kubeconfig-ii" {
		t.Errorf("kubeconfig %q, want the renewed one", kc)
	}
	// A renewal that fails keeps the certificate while it is valid, and is
	// an error once it is not.
	fail = true
	now = now.Add(52 * time.Minute)
	if k, err := c.client(ctx); err != nil || k != second {
		t.Errorf("failed renewal of a valid certificate: %v, same client %t", err, k == second)
	}
	now = now.Add(10 * time.Minute)
	if _, err := c.client(ctx); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired certificate: %v", err)
	}
}

// The end of the registry admin's use asks for the cluster again: with a
// certificate that ended during a long promotion, the rotation and the
// resumption still work.
func TestStage3RegistryAdminCleansUpWithARenewedCertificate(t *testing.T) {
	r := newInstalledRegistry(t)
	r.addSchedules()
	now := r.sess.d.now()
	creds := r.sess.d.cluster
	renewals := 0
	creds.now = func() time.Time { return now }
	creds.cred.NotAfter = now.Add(time.Hour)
	creds.obtain = func(context.Context) (*identity.Credential, error) {
		renewals++
		return &identity.Credential{Kubeconfig: creds.cred.Kubeconfig, NotAfter: now.Add(time.Hour)}, nil
	}
	creds.connect = func(*identity.Credential) (kubernetes.Interface, error) { return r.kube, nil }
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	if renewals != 0 {
		t.Fatalf("%d renewals of a fresh certificate", renewals)
	}
	// The promotion lasts until after the first certificate has ended: only
	// what asks for the cluster again afterwards can still reach it.
	expiry := creds.cred.NotAfter
	r.w.env.promoteAll = func(context.Context, mirror.Options) ([]mirror.Result, error) {
		now = now.Add(61 * time.Minute)
		return nil, nil
	}
	r.kube.PrependReactor("*", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		if now.After(expiry) && renewals == 0 {
			return true, nil, apierrors.NewUnauthorized("the client certificate has expired")
		}
		return false, nil, nil
	})
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatalf("promotion and clean-up with an expired first certificate: %v", err)
	}
	if renewals == 0 || len(r.rotates) != 1 {
		t.Errorf("%d renewals, %d rotation jobs", renewals, len(r.rotates))
	}
	r.requireSchedulesRestored("false,false,false")
}

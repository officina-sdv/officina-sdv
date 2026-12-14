// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const (
	// rotatedAfterInstall is the registry admin password nobody holds once
	// the installation has rotated it.
	rotatedAfterInstall = "rotated-after-installation-nobody-holds-0001"
	rotatedAfterUse     = "rotated-after-the-deployers-use-00000002"

	actionAdminIssue    = "deployer.registry-admin-issue"
	actionAdminRotation = "deployer.registry-admin-rotation"
)

const rotateJobManifest = `apiVersion: batch/v1
kind: Job
metadata:
  generateName: officina-handshake-rotate-harbor-admin-
  namespace: officina-handshake
spec:
  template:
    spec:
      restartPolicy: Never
      serviceAccountName: officina-handshake
      containers:
        - name: rotate-harbor-admin
          image: harbor.lab1.example.org/officina-mirror/officina-sdv/officina-handshake@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          args: [rotate-harbor-admin, --zone=lab1.example.org]
`

var configMaps = schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}

// installedRegistry is a lab after its installation: the registry accepts
// only an admin password nobody holds, and the handshake's on-demand jobs
// issue a one-time password and rotate it.
type installedRegistry struct {
	*stage3Fixture
	w *stage3Wiring
	// installPassword is the install-time password of Secret harbor/harbor-admin.
	installPassword string
	issues, rotates []*batchv1.Job
	// failIssue and failRotate fail the job; noHandover completes the issue
	// job without its Secret.
	failIssue, failRotate, noHandover bool
	// failIssues fails that many issue jobs, then they succeed.
	failIssues int
	// acceptsPerIssue, when set, lets the registry accept each issued
	// password for that many requests before something else replaces it.
	acceptsPerIssue int
	// unstableIssues, when set, limits acceptsPerIssue to that many issues;
	// later passwords stay.
	unstableIssues int
	// schedules are the suspend states of the scheduled jobs seen when each
	// of the run's jobs started.
	schedules []string
	// session, when set, is the admin session each of the lab's jobs records
	// before it signs in to the registry; a job whose session is refused
	// fails.
	session func() bool
}

const (
	reconcileCronJob = "officina-handshake-reconcile-break-glass"
	robotsCronJob    = "officina-handshake-rotate-robots"
	rotationCron     = "officina-secret-rotation"
	replacedByOthers = "replaced-by-a-scheduled-job-of-the-lab-0003"
)

var (
	cronWorkflows = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "cronworkflows"}
	workflows     = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "workflows"}
)

// addSchedules adds the lab's scheduled jobs that replace the registry
// admin password: the two CronJobs and the rotation CronWorkflow.
func (r *installedRegistry) addSchedules() {
	r.t.Helper()
	for _, name := range []string{reconcileCronJob, robotsCronJob} {
		no := false
		if err := r.kube.Tracker().Add(&batchv1.CronJob{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "officina-handshake"},
			Spec:       batchv1.CronJobSpec{Schedule: "7 * * * *", Suspend: &no},
		}); err != nil {
			r.t.Fatal(err)
		}
	}
	cw := &unstructured.Unstructured{}
	cw.SetAPIVersion("argoproj.io/v1alpha1")
	cw.SetKind("CronWorkflow")
	cw.SetNamespace("officina-handshake")
	cw.SetName(rotationCron)
	_ = unstructured.SetNestedField(cw.Object, "UTC", "spec", "timezone")
	if err := r.dyn.Tracker().Add(cw); err != nil {
		r.t.Fatal(err)
	}
}

// suspended returns the suspend state of each scheduled job and whether any
// still carries an annotation of the deployer.
func (r *installedRegistry) suspended() (state string, marked bool) {
	r.t.Helper()
	// Read from the trackers: this also runs inside a reactor of the fake.
	var parts []string
	for _, name := range []string{reconcileCronJob, robotsCronJob} {
		obj, err := r.kube.Tracker().Get(cronJobs, "officina-handshake", name)
		if err != nil {
			r.t.Fatal(err)
		}
		cj := obj.(*batchv1.CronJob)
		parts = append(parts, fmt.Sprint(cj.Spec.Suspend != nil && *cj.Spec.Suspend))
		marked = marked || len(cj.Annotations) > 0
	}
	obj, err := r.dyn.Tracker().Get(cronWorkflows, "officina-handshake", rotationCron)
	if err != nil {
		r.t.Fatal(err)
	}
	cw := obj.(*unstructured.Unstructured)
	s, _, _ := unstructured.NestedBool(cw.Object, "spec", "suspend")
	parts = append(parts, fmt.Sprint(s))
	return strings.Join(parts, ","), marked || len(cw.GetAnnotations()) > 0
}

var cronJobs = schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "cronjobs"}

// suspendCronJob sets a CronJob's suspend state and annotations.
func (r *installedRegistry) suspendCronJob(name string, annotations map[string]string) {
	r.t.Helper()
	cj, err := r.kube.BatchV1().CronJobs("officina-handshake").Get(r.ctx, name, metav1.GetOptions{})
	if err != nil {
		r.t.Fatal(err)
	}
	yes := true
	cj.Spec.Suspend, cj.Annotations = &yes, annotations
	if _, err := r.kube.BatchV1().CronJobs("officina-handshake").Update(r.ctx, cj, metav1.UpdateOptions{}); err != nil {
		r.t.Fatal(err)
	}
}

// handshakeJob is a job of the lab itself with the given arguments.
func handshakeJobObject(name string, done bool, args ...string) *batchv1.Job {
	j := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "officina-handshake"},
		Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "job", Args: args}},
		}}},
	}
	if done {
		j.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}}
	}
	return j
}

func newInstalledRegistry(t *testing.T) *installedRegistry {
	t.Helper()
	r := &installedRegistry{stage3Fixture: newStage3Fixture(t)}
	f := r.stage3Fixture
	f.sess.operator = planner.Operator{Username: "alice", Verified: true, Roles: []string{"officina-admin"}}
	if err := f.kube.Tracker().Add(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "officina-handshake-jobs", Namespace: "officina-handshake"},
		Data: map[string]string{
			"break-glass-issue-harbor.yaml": jobManifest("harbor"),
			"rotate-harbor-admin.yaml":      rotateJobManifest,
		},
	}); err != nil {
		t.Fatal(err)
	}
	f.kube.PrependReactor("create", "jobs", func(a k8stesting.Action) (bool, runtime.Object, error) {
		j := a.(k8stesting.CreateAction).GetObject().(*batchv1.Job)
		args := j.Spec.Template.Spec.Containers[0].Args
		cond := batchv1.JobComplete
		if _, err := r.dyn.Tracker().Get(cronWorkflows, "officina-handshake", rotationCron); err == nil {
			state, _ := r.suspended()
			r.schedules = append(r.schedules, args[0]+":"+state)
		}
		noSession := r.session != nil && !r.session()
		switch args[0] {
		case "break-glass-issue":
			f.log.add("job:issue")
			r.issues = append(r.issues, j.DeepCopy())
			if r.failIssue || r.failIssues > 0 || noSession {
				r.failIssues--
				cond = batchv1.JobFailed
				break
			}
			// Each issue hands over another password.
			pw := issuedPassword
			if n := len(r.issues); n > 1 {
				pw = fmt.Sprintf("%s-%d", issuedPassword, n)
			}
			r.harbor.mu.Lock()
			r.harbor.adminPassword, r.harbor.acceptsLeft = pw, 0
			if r.unstableIssues == 0 || len(r.issues) <= r.unstableIssues {
				r.harbor.acceptsLeft = r.acceptsPerIssue
			}
			r.harbor.mu.Unlock()
			for _, arg := range args {
				if name, ok := strings.CutPrefix(arg, "--handover-secret="); ok && !r.noHandover {
					_ = f.kube.Tracker().Add(&corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "officina-handshake",
							Labels: map[string]string{"app.kubernetes.io/component": "break-glass-handover", "app.kubernetes.io/name": "officina-handshake"}},
						Data: map[string][]byte{"password": []byte(pw)}})
				}
			}
		case "rotate-harbor-admin":
			f.log.add("job:rotate")
			r.rotates = append(r.rotates, j.DeepCopy())
			if r.failRotate || noSession {
				cond = batchv1.JobFailed
				break
			}
			r.setRegistryPassword(rotatedAfterUse)
			r.markAlertsRotated()
		default:
			t.Errorf("unexpected job %v", args)
		}
		j.Status.Conditions = append(j.Status.Conditions, batchv1.JobCondition{Type: cond, Status: corev1.ConditionTrue})
		return false, nil, nil
	})
	r.w, _ = f.wiring()
	r.w.deployerToken = deployerToken
	if err := r.w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	pw, err := stages.HarborAdminPassword(f.ctx, f.kube)
	if err != nil {
		t.Fatal(err)
	}
	r.installPassword = pw
	r.setRegistryPassword(rotatedAfterInstall)
	return r
}

func (r *installedRegistry) setRegistryPassword(pw string) {
	r.harbor.mu.Lock()
	defer r.harbor.mu.Unlock()
	r.harbor.adminPassword = pw
}

func (r *installedRegistry) registryPassword() string {
	r.harbor.mu.Lock()
	defer r.harbor.mu.Unlock()
	return r.harbor.adminPassword
}

// requests returns the credentials of the registry requests so far.
func (r *installedRegistry) requests() []string {
	r.harbor.mu.Lock()
	defer r.harbor.mu.Unlock()
	return slices.Clone(r.harbor.users)
}

// markAlertsRotated does what the rotation job does in the lab: it records
// the rotation on the pending alerts of the registry admin.
func (r *installedRegistry) markAlertsRotated() {
	obj, err := r.kube.Tracker().Get(configMaps, audit.AlertsNamespace, audit.AlertsConfigMap)
	if err != nil {
		return
	}
	cm := obj.(*corev1.ConfigMap).DeepCopy()
	for id, v := range cm.Data {
		var a audit.Alert
		if json.Unmarshal([]byte(v), &a) != nil || a.Account != audit.AccountHarborAdmin || a.Rotation.Status != audit.RotationPending {
			continue
		}
		a.MarkRotated(r.sess.d.now())
		b, _ := json.Marshal(a)
		cm.Data[id] = string(b)
	}
	if err := r.kube.Tracker().Update(configMaps, cm, audit.AlertsNamespace); err != nil {
		r.t.Error(err)
	}
}

func (r *installedRegistry) alerts() []audit.Alert {
	r.t.Helper()
	all, err := audit.Alerts{Kube: r.kube}.List(r.ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	return all
}

// auditResults returns the results of the run's audit events of an action.
func (r *installedRegistry) auditResults(action string) []string {
	r.t.Helper()
	var out []string
	for _, ev := range r.sess.events {
		b, err := json.Marshal(ev)
		if err != nil {
			r.t.Fatal(err)
		}
		var doc struct {
			What   struct{ Action string }
			Result string
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			r.t.Fatal(err)
		}
		if doc.What.Action == action {
			out = append(out, doc.Result)
		}
	}
	return out
}

// reported returns the message the command reports for an error of the
// stage.
func reported(err error) string {
	var ee *exitError
	if errors.As(asExit(err, "apply-failed"), &ee) {
		return ee.msg
	}
	return ""
}

// requireNoPassword fails when the one-time password is anywhere but the
// requests to the registry: the output, an error, the audit events, the
// alerts and their Events, a file, or a Secret left behind.
func (r *installedRegistry) requireNoPassword(errs ...error) {
	r.t.Helper()
	found := func(where, text string) {
		if strings.Contains(text, issuedPassword) {
			r.t.Errorf("the one-time password is in %s", where)
		}
	}
	found("standard output", r.stdout.String())
	found("standard error", r.stderr.String())
	for _, err := range errs {
		if err != nil {
			found("an error", err.Error())
		}
	}
	events, err := json.Marshal(r.sess.events)
	if err != nil {
		r.t.Fatal(err)
	}
	found("the audit events", string(events))
	cms, _ := r.kube.CoreV1().ConfigMaps(metav1.NamespaceAll).List(r.ctx, metav1.ListOptions{})
	for _, cm := range cms.Items {
		for _, v := range cm.Data {
			found("ConfigMap "+cm.Namespace+"/"+cm.Name, v)
		}
	}
	evs, _ := r.kube.CoreV1().Events(metav1.NamespaceAll).List(r.ctx, metav1.ListOptions{})
	for _, ev := range evs.Items {
		found("Event "+ev.Name, ev.Message+ev.Reason)
	}
	for _, dir := range []string{r.sess.d.stateDir, r.env.runRoot} {
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				data, _ := os.ReadFile(p)
				found("file "+p, string(data))
			}
			return nil
		})
	}
	left, _ := r.kube.CoreV1().Secrets("officina-handshake").List(r.ctx, metav1.ListOptions{})
	if len(left.Items) != 0 {
		r.t.Errorf("%d hand-over Secret(s) left", len(left.Items))
	}
	jobs, _ := r.kube.BatchV1().Jobs("officina-handshake").List(r.ctx, metav1.ListOptions{})
	if len(jobs.Items) != 0 {
		r.t.Errorf("%d job(s) left", len(jobs.Items))
	}
}

// While the registry accepts the install-time password (a first
// installation, before the rotation), stage 3 uses it: no one-time
// password, no rotation, no alert.
func TestStage3RegistryAdminInstallTimePasswordAccepted(t *testing.T) {
	r := newInstalledRegistry(t)
	r.setRegistryPassword(r.installPassword)
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatal(err)
	}
	if len(r.issues) != 0 || len(r.rotates) != 0 {
		t.Errorf("%d issue and %d rotation job(s) on a registry that accepts the install-time password", len(r.issues), len(r.rotates))
	}
	if a := r.alerts(); len(a) != 0 {
		t.Errorf("alerts raised: %+v", a)
	}
	for _, u := range r.requests() {
		if u != "admin:"+r.installPassword {
			t.Fatal("a request was not made as admin with the install-time password")
		}
	}
	if len(r.harbor.projects) != 2 || r.harbor.pushRobots() != 1 {
		t.Errorf("%d projects, %d robots", len(r.harbor.projects), r.harbor.pushRobots())
	}
	if got := r.registryPassword(); got != r.installPassword {
		t.Error("the registry admin password changed")
	}
}

// Once the installation has rotated the registry admin password, stage 3
// obtains a one-time password through the handshake's issue job, configures
// the registry and promotes with it, has it rotated, and leaves an expected
// alert attributed to the run, which the rotation closes.
func TestStage3RegistryAdminOneTimePasswordAfterInstallation(t *testing.T) {
	r := newInstalledRegistry(t)
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatalf("configure the registry: %v\n%s", err, r.stderr.String())
	}
	if len(r.issues) != 1 {
		t.Fatalf("%d issue jobs, want one", len(r.issues))
	}
	j := r.issues[0]
	args := strings.Join(j.Spec.Template.Spec.Containers[0].Args, " ")
	if j.Namespace != "officina-handshake" || !strings.Contains(args, "--account=harbor") ||
		!strings.Contains(args, "--handover-secret="+j.Name) || !strings.Contains(j.Name, strings.ToLower(s3RunID)) {
		t.Errorf("issue job %s/%s args %s", j.Namespace, j.Name, args)
	}
	if len(r.rotates) != 0 {
		t.Fatal("the password was rotated before the promotion, which needs the admin account for the run's push account and the scans")
	}
	if len(r.harbor.projects) != 2 || r.harbor.schedule == nil || r.harbor.allowlist == nil {
		t.Errorf("registry configuration: %d projects, schedule %v, allowlist %v", len(r.harbor.projects), r.harbor.schedule, r.harbor.allowlist)
	}

	// The alert exists before the first use and names the deployer's run.
	alerts := r.alerts()
	if len(alerts) != 1 {
		t.Fatalf("%d alerts, want one", len(alerts))
	}
	a := alerts[0]
	if a.Account != audit.AccountHarborAdmin || !a.Expected || a.Rotation.Status != audit.RotationPending || a.RotationJob != "rotate-harbor-admin" {
		t.Errorf("alert %+v", a)
	}
	op := a.Operator
	if op.RunID != s3RunID || op.Operation != "apply" || op.Username != "alice" || !op.Verified || !strings.Contains(op.Reason, "deployer") {
		t.Errorf("the alert does not name the deployer's run and its expected use: %+v", op)
	}
	evs, err := r.kube.CoreV1().Events(audit.AlertsNamespace).List(r.ctx, metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || !strings.Contains(evs.Items[0].Message, a.ID) {
		t.Errorf("warning Event of the alert: %v %v", evs.Items, err)
	}

	if err := r.w.promote(r.ctx); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if r.harbor.pushRobots() != 1 || len(r.promoted) != 1 {
		t.Errorf("%d robots, %d promotions", r.harbor.pushRobots(), len(r.promoted))
	}
	if len(r.issues) != 1 || len(r.rotates) != 1 {
		t.Fatalf("%d issue and %d rotation jobs, want one each for the run", len(r.issues), len(r.rotates))
	}
	if rj := r.rotates[0]; rj.Namespace != "officina-handshake" || !strings.Contains(rj.Name, strings.ToLower(s3RunID)) ||
		!slices.Contains(rj.Spec.Template.Spec.Containers[0].Args, "--zone=lab1.example.org") {
		t.Errorf("rotation job %s/%s %v", rj.Namespace, rj.Name, rj.Spec.Template.Spec.Containers[0].Args)
	}
	if got := r.registryPassword(); got != rotatedAfterUse {
		t.Error("the one-time password is still the registry's admin password")
	}
	issue, alertAt, promote, rotate := r.log.first("job:issue"), r.log.first("harbor:HEAD /api/v2.0/projects"), r.log.first("promote"), r.log.first("job:rotate")
	if issue < 0 || issue > alertAt || alertAt > promote || promote > rotate {
		t.Errorf("order issue %d, configuration %d, promotion %d, rotation %d: %v", issue, alertAt, promote, rotate, r.log.all())
	}

	// The install-time password is tried once; everything else uses the
	// one-time password.
	stale, oneTime := 0, 0
	for _, u := range r.requests() {
		switch u {
		case "admin:" + r.installPassword:
			stale++
		case "admin:" + issuedPassword:
			oneTime++
		default:
			t.Errorf("a request with other credentials")
		}
	}
	if stale != 3 || oneTime == 0 {
		t.Errorf("%d requests with the install-time password (want three: the check and its two repeats), %d with the one-time password", stale, oneTime)
	}

	// The rotation closes the expected alert.
	alerts = r.alerts()
	if len(alerts) != 1 || alerts[0].State() != audit.StateClosed || len(audit.Outstanding(alerts)) != 0 {
		t.Errorf("after the rotation: %+v", alerts)
	}
	if got := r.auditResults(actionAdminIssue); !slices.Equal(got, []string{audit.ResultSuccess}) {
		t.Errorf("audit events %s: %v", actionAdminIssue, got)
	}
	if got := r.auditResults(actionAdminRotation); !slices.Equal(got, []string{audit.ResultSuccess}) {
		t.Errorf("audit events %s: %v", actionAdminRotation, got)
	}
	if logged := r.stderr.String(); !strings.Contains(logged, "one-time") || !strings.Contains(logged, "rotated") {
		t.Errorf("the stage did not say that it issued and rotated a one-time password:\n%s", logged)
	}
	r.requireNoPassword()
}

// The whole stage passes on an installed lab, and the password is rotated
// before the stage goes on to the add-ons.
func TestStage3RunsOnAnInstalledLab(t *testing.T) {
	r := newInstalledRegistry(t)
	stage2 := &stages.Stage2{Config: r.cfg, Lock: r.lock, PlanDir: t.TempDir(), Tofu: stage2Tofu{log: r.log}}
	_, opts := r.wiring()
	s3 := r.w.stage(stage2, opts)
	s3.Tofu = stage3Tofu{log: r.log}
	if err := r.kube.Tracker().Add(&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "openbao", Namespace: "openbao"}}); err != nil {
		t.Fatal(err)
	}
	if err := s3.Run(r.ctx, &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatalf("stage 3: %v\n%s", err, r.stderr.String())
	}
	last := -1
	for _, step := range []string{"job:issue", "harbor:PUT /api/v2.0/system/CVEAllowlist", "harbor:POST /api/v2.0/robots", "promote", "job:rotate", "repoint"} {
		i := r.log.first(step)
		if i < 0 || i < last {
			t.Fatalf("step %q at %d, after %d: %v", step, i, last, r.log.all())
		}
		last = i
	}
	if a := r.alerts(); len(a) != 1 || a[0].State() != audit.StateClosed {
		t.Errorf("alerts %+v", a)
	}
	r.requireNoPassword()
}

// A one-time password that cannot be issued is tried three times, then the
// stage stops with a clear error instead of waiting; nothing is configured,
// no alert is left, and because an issue job ran, the password it may have
// set is rotated.
func TestStage3RegistryAdminIssueFailure(t *testing.T) {
	for name, set := range map[string]func(*installedRegistry){
		"the issue job fails":    func(r *installedRegistry) { r.failIssue = true },
		"nothing is handed over": func(r *installedRegistry) { r.noHandover = true },
		"the one-time Secret cannot be read": func(r *installedRegistry) {
			r.kube.PrependReactor("get", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
				if a.GetNamespace() != "officina-handshake" {
					return false, nil, nil
				}
				return true, nil, errors.New("the API server does not answer")
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newInstalledRegistry(t)
			set(r)
			err := r.w.configureHarbor(r.ctx)
			if err == nil {
				t.Fatal("the registry was configured without an accepted admin password")
			}
			if msg := reported(err); !strings.Contains(msg, "one-time") || strings.Contains(msg, "timed out") {
				t.Errorf("the reported error does not say that no one-time password could be issued: %q", msg)
			}
			if len(r.issues) != 3 {
				t.Errorf("%d issue jobs, want three attempts", len(r.issues))
			}
			names := map[string]bool{}
			for _, j := range r.issues {
				names[j.Name] = true
			}
			if len(names) != len(r.issues) {
				t.Errorf("issue jobs share a name: %v", names)
			}
			if len(r.rotates) != 1 {
				t.Errorf("%d rotation jobs after an issue job ran, want one", len(r.rotates))
			}
			if len(r.harbor.projects) != 0 {
				t.Errorf("projects %v", r.harbor.projects)
			}
			if len(audit.Outstanding(r.alerts())) != 0 {
				t.Errorf("outstanding alerts %+v", r.alerts())
			}
			if got := r.auditResults(actionAdminIssue); !slices.Equal(got, []string{audit.ResultFailure}) {
				t.Errorf("audit events %s: %v", actionAdminIssue, got)
			}
			// The promotion does not try again in the same run.
			if perr := r.w.promote(r.ctx); perr == nil || len(r.issues) != 3 || len(r.rotates) != 1 || len(r.promoted) != 0 {
				t.Errorf("promotion after the failed issue: %v, %d issue jobs, %d promotions", perr, len(r.issues), len(r.promoted))
			}
			r.requireNoPassword(err)
		})
	}
}

// A failed rotation is an error of the stage and stays visible on the alert.
func TestStage3RegistryAdminRotationFailure(t *testing.T) {
	r := newInstalledRegistry(t)
	r.failRotate = true
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	// The promotion fails too: the run reports both and keeps the exit
	// status of the first.
	r.promErr = &mirror.Error{Component: "example-app", Ref: "harbor.lab1.example.org/officina-mirror/x@sha256:00", Reason: "critical findings"}
	err := r.w.promote(r.ctx)
	if err == nil {
		t.Fatal("a failed rotation passed")
	}
	if msg := reported(err); !strings.Contains(msg, "rotate the registry admin password") || !strings.Contains(msg, "critical findings") || exitCode(err) != 8 {
		t.Fatalf("reported %q with exit status %d, want the scan gate's refusal (8) and the failed rotation", msg, exitCode(err))
	}
	if len(r.rotates) != 1 {
		t.Errorf("%d rotation jobs", len(r.rotates))
	}
	alerts := r.alerts()
	if len(alerts) != 1 || alerts[0].State() != audit.StateRotationFailed || len(audit.Outstanding(alerts)) != 1 {
		t.Errorf("the alert does not show the failed rotation: %+v", alerts)
	}
	if got := r.auditResults(actionAdminRotation); !slices.Equal(got, []string{audit.ResultFailure}) {
		t.Errorf("audit events %s: %v", actionAdminRotation, got)
	}
	r.requireNoPassword(err)

	// The next run issues a new password and rotates it; that rotation also
	// settles the alert of the run whose rotation failed.
	r.failRotate, r.promErr = false, nil
	r.w, _ = r.wiring()
	r.w.deployerToken = deployerToken
	if err := r.w.configureHarbor(r.ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.w.promote(r.ctx); err != nil {
		t.Fatal(err)
	}
	alerts = r.alerts()
	if len(alerts) != 2 || len(audit.Outstanding(alerts)) != 0 {
		t.Fatalf("after the next run's rotation: %+v", alerts)
	}
	for _, a := range alerts {
		if a.State() != audit.StateClosed {
			t.Errorf("alert %s is %s after the rotation", a.ID, a.State())
		}
	}
	r.requireNoPassword()
}

// A failure after the issue still rotates the password: of the registry
// configuration, of the promotion, and of the alert.
func TestStage3RegistryAdminRotatesAfterAFailedUse(t *testing.T) {
	t.Run("configuration", func(t *testing.T) {
		r := newInstalledRegistry(t)
		r.harbor.failPath = "system/CVEAllowlist"
		err := r.w.configureHarbor(r.ctx)
		if err == nil {
			t.Fatal("a refused allowlist passed")
		}
		if len(r.rotates) != 1 || r.registryPassword() != rotatedAfterUse {
			t.Errorf("%d rotation jobs after the failed configuration", len(r.rotates))
		}
		if a := r.alerts(); len(a) != 1 || a[0].State() != audit.StateClosed {
			t.Errorf("alerts %+v", a)
		}
		r.requireNoPassword(err)
	})
	t.Run("promotion", func(t *testing.T) {
		r := newInstalledRegistry(t)
		if err := r.w.configureHarbor(r.ctx); err != nil {
			t.Fatal(err)
		}
		r.promErr = errors.New("the scan gate refused an image")
		err := r.w.promote(r.ctx)
		if !errors.Is(err, r.promErr) {
			t.Fatalf("the promotion's error is lost: %v", err)
		}
		if len(r.rotates) != 1 || r.registryPassword() != rotatedAfterUse {
			t.Errorf("%d rotation jobs after the failed promotion", len(r.rotates))
		}
		r.requireNoPassword(err)
	})
	t.Run("alert", func(t *testing.T) {
		r := newInstalledRegistry(t)
		refuse := func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("the alert store refuses the write")
		}
		r.kube.PrependReactor("create", "configmaps", refuse)
		r.kube.PrependReactor("update", "configmaps", refuse)
		err := r.w.configureHarbor(r.ctx)
		if err == nil || !strings.Contains(err.Error(), "alert") {
			t.Fatalf("the admin account was used without its alert: %v", err)
		}
		if len(r.harbor.projects) != 0 {
			t.Errorf("projects %v configured without the alert", r.harbor.projects)
		}
		if len(r.issues) != 1 || len(r.rotates) != 1 || r.registryPassword() != rotatedAfterUse {
			t.Errorf("%d issue and %d rotation jobs: an issued password without alert must be rotated at once", len(r.issues), len(r.rotates))
		}
		r.requireNoPassword(err)
	})
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// The lab replaces the registry admin password on its own: every command of
// the handshake that signs in as the registry admin ends by replacing the
// password. These are the scheduled ones and the subcommands that do so.
var (
	// adminCronJobs are the CronJobs in officina-handshake whose jobs
	// replace the registry admin password.
	adminCronJobs = []string{"officina-handshake-reconcile-break-glass", "officina-handshake-rotate-robots"}
	// adminSubcommands are the handshake subcommands that replace it; a job
	// runs one as the first argument of its container.
	adminSubcommands = []string{"harbor", "rotate-harbor-admin", "reconcile-break-glass", "rotate-robots"}
)

const (
	// adminCronWorkflow is the scheduled secret rotation, which replaces the
	// password when it renews the registry's sign-on secret.
	adminCronWorkflow = "officina-secret-rotation"
	// suspendedByAnnotation marks a schedule this deployer suspended, with
	// the run that did it. A schedule without the mark was suspended by
	// somebody else and is left as it is.
	suspendedByAnnotation = "officina-sdv.github.io/suspended-by-run"
)

var (
	cronWorkflowResource = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "cronworkflows"}
	workflowResource     = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "workflows"}
)

// adminWriters keeps the lab's own jobs that replace the registry admin
// password away from one run's use of a one-time password.
type adminWriters struct {
	// kube returns the cluster with the run's current certificate.
	kube func(ctx context.Context) (kubernetes.Interface, error)
	// dynamic reaches the scheduled secret rotation; nil leaves it alone.
	dynamic func(ctx context.Context) (dynamic.Interface, error)
	runID   string
	// poller bounds the wait for running jobs.
	poller stages.Poller
	log    *slog.Logger
}

func suspendPatch(runID string) []byte {
	b, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{suspendedByAnnotation: runID}},
		"spec":     map[string]any{"suspend": true},
	})
	return b
}

var resumePatch = []byte(`{"metadata":{"annotations":{"` + suspendedByAnnotation + `":null}},"spec":{"suspend":false}}`)

// absent reports that a schedule or its kind is not in the lab.
func absent(err error) bool {
	return apierrors.IsNotFound(err) || meta.IsNoMatchError(err)
}

// suspend suspends the schedules and marks each one it changed. A schedule
// already suspended by somebody else stays unmarked; one that carries the
// mark of a run that was killed is taken over.
func (w *adminWriters) suspend(ctx context.Context) error {
	kube, err := w.kube(ctx)
	if err != nil {
		return err
	}
	cronJobs := kube.BatchV1().CronJobs(handshakeNamespace)
	for _, name := range adminCronJobs {
		cj, err := cronJobs.Get(ctx, name, metav1.GetOptions{})
		if absent(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("scheduled job %s: %w", name, err)
		}
		_, marked := cj.Annotations[suspendedByAnnotation]
		if cj.Spec.Suspend != nil && *cj.Spec.Suspend && !marked {
			continue
		}
		if _, err := cronJobs.Patch(ctx, name, types.MergePatchType, suspendPatch(w.runID), metav1.PatchOptions{}); err != nil {
			return fmt.Errorf("suspend the scheduled job %s: %w", name, err)
		}
	}
	rotation, err := w.rotation(ctx)
	if err != nil || rotation == nil {
		return err
	}
	cw, err := rotation.Get(ctx, adminCronWorkflow, metav1.GetOptions{})
	if absent(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("scheduled secret rotation %s: %w", adminCronWorkflow, err)
	}
	suspended, _, _ := unstructured.NestedBool(cw.Object, "spec", "suspend")
	if _, marked := cw.GetAnnotations()[suspendedByAnnotation]; suspended && !marked {
		return nil
	}
	if _, err := rotation.Patch(ctx, adminCronWorkflow, types.MergePatchType, suspendPatch(w.runID), metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("suspend the scheduled secret rotation %s: %w", adminCronWorkflow, err)
	}
	return nil
}

// resume puts every schedule that carries the deployer's mark back to work
// and removes the mark, whatever happened to the caller's context.
func (w *adminWriters) resume(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	var errs []error
	kube, err := w.kube(ctx)
	if err != nil {
		return err
	}
	cronJobs := kube.BatchV1().CronJobs(handshakeNamespace)
	for _, name := range adminCronJobs {
		cj, err := cronJobs.Get(ctx, name, metav1.GetOptions{})
		if absent(err) {
			continue
		}
		if err == nil {
			if _, marked := cj.Annotations[suspendedByAnnotation]; !marked {
				continue
			}
			_, err = cronJobs.Patch(ctx, name, types.MergePatchType, resumePatch, metav1.PatchOptions{})
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("resume the scheduled job %s: %w", name, err))
		}
	}
	rotation, err := w.rotation(ctx)
	if err == nil && rotation != nil {
		var cw *unstructured.Unstructured
		cw, err = rotation.Get(ctx, adminCronWorkflow, metav1.GetOptions{})
		if absent(err) {
			err = nil
		} else if err == nil {
			if _, marked := cw.GetAnnotations()[suspendedByAnnotation]; marked {
				_, err = rotation.Patch(ctx, adminCronWorkflow, types.MergePatchType, resumePatch, metav1.PatchOptions{})
			}
		}
	}
	if err != nil {
		errs = append(errs, fmt.Errorf("resume the scheduled secret rotation %s: %w", adminCronWorkflow, err))
	}
	return errors.Join(errs...)
}

func (w *adminWriters) rotation(ctx context.Context) (dynamic.ResourceInterface, error) {
	if w.dynamic == nil {
		return nil, nil
	}
	dyn, err := w.dynamic(ctx)
	if err != nil {
		return nil, err
	}
	return dyn.Resource(cronWorkflowResource).Namespace(handshakeNamespace), nil
}

// replacesAdmin reports whether a job of the lab replaces the registry admin
// password when it ends.
func replacesAdmin(j *batchv1.Job) bool {
	cs := j.Spec.Template.Spec.Containers
	if len(cs) == 0 || len(cs[0].Args) == 0 {
		return false
	}
	args := cs[0].Args
	if args[0] == "break-glass-issue" {
		return slices.Contains(args, "--account=harbor")
	}
	return slices.Contains(adminSubcommands, args[0])
}

func finished(j *batchv1.Job) bool {
	for _, c := range j.Status.Conditions {
		if c.Status == corev1.ConditionTrue && (c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed) {
			return true
		}
	}
	return false
}

// running returns the lab's jobs and secret rotations that are not finished
// and replace the registry admin password.
func (w *adminWriters) running(ctx context.Context) ([]string, error) {
	kube, err := w.kube(ctx)
	if err != nil {
		return nil, err
	}
	jobs, err := kube.BatchV1().Jobs(handshakeNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var names []string
	for i := range jobs.Items {
		if j := &jobs.Items[i]; replacesAdmin(j) && !finished(j) {
			names = append(names, "job "+j.Name)
		}
	}
	if w.dynamic == nil {
		return names, nil
	}
	dyn, err := w.dynamic(ctx)
	if err != nil {
		return nil, err
	}
	wfs, err := dyn.Resource(workflowResource).Namespace(handshakeNamespace).List(ctx, metav1.ListOptions{})
	if absent(err) {
		return names, nil
	}
	if err != nil {
		return nil, err
	}
	for _, wf := range wfs.Items {
		// Only the secret rotation replaces the registry admin password.
		if tpl, _, _ := unstructured.NestedString(wf.Object, "spec", "workflowTemplateRef", "name"); tpl != adminCronWorkflow {
			continue
		}
		switch phase, _, _ := unstructured.NestedString(wf.Object, "status", "phase"); phase {
		case "Succeeded", "Failed", "Error":
		default:
			names = append(names, "secret rotation "+wf.GetName())
		}
	}
	return names, nil
}

// quiet waits until none of the lab's jobs that replace the registry admin
// password is running, so that the run's own issue or rotation job never
// runs next to one. It fails after the bound, naming what still runs.
func (w *adminWriters) quiet(ctx context.Context) error {
	var last []string
	said := false
	err := w.poller.Wait(ctx, "the lab's own jobs that replace the registry admin password", func(ctx context.Context) (bool, string, error) {
		names, err := w.running(ctx)
		if err != nil {
			return false, "", err
		}
		if last = names; len(names) == 0 {
			return true, "", nil
		}
		if !said && w.log != nil {
			said = true
			w.log.Info("waiting for the lab's own jobs that replace the registry admin password", "running", strings.Join(names, ", "))
		}
		return false, "still running: " + strings.Join(names, ", "), nil
	})
	if err != nil && len(last) > 0 {
		return fmt.Errorf("%w; delete a job that cannot finish, then run apply again", err)
	}
	return err
}

// leftBehind is what a run that was killed during its use of a one-time
// password left in the lab.
type leftBehind struct {
	// schedules are the schedules that carry the mark of another run, each
	// with that run.
	schedules []string
	// secrets and jobs are hand-over Secrets and jobs of an earlier run.
	secrets, jobs []string
	// accounts are the break-glass accounts whose password such a run may
	// have issued.
	accounts []string
}

func (l leftBehind) empty() bool {
	return len(l.schedules) == 0 && len(l.secrets) == 0 && len(l.jobs) == 0
}

func (l *leftBehind) account(name string) {
	if !slices.Contains(l.accounts, name) {
		l.accounts = append(l.accounts, name)
	}
}

// left finds what an earlier run left behind. It reads only.
func (w *adminWriters) left(ctx context.Context) (leftBehind, error) {
	var l leftBehind
	kube, err := w.kube(ctx)
	if err != nil {
		return l, err
	}
	for _, name := range adminCronJobs {
		cj, err := kube.BatchV1().CronJobs(handshakeNamespace).Get(ctx, name, metav1.GetOptions{})
		if absent(err) {
			continue
		}
		if err != nil {
			return l, err
		}
		if run, marked := cj.Annotations[suspendedByAnnotation]; marked && run != w.runID {
			l.schedules = append(l.schedules, "CronJob "+name+" (run "+run+")")
		}
	}
	if rotation, err := w.rotation(ctx); err == nil && rotation != nil {
		if cw, err := rotation.Get(ctx, adminCronWorkflow, metav1.GetOptions{}); err == nil {
			if run, marked := cw.GetAnnotations()[suspendedByAnnotation]; marked && run != w.runID {
				l.schedules = append(l.schedules, "CronWorkflow "+adminCronWorkflow+" (run "+run+")")
			}
		}
	}
	if len(l.schedules) > 0 {
		// A run suspends the schedules just before it issues.
		l.account("harbor")
	}
	owner := func(name string) {
		for account := range rotationJobs {
			if strings.HasPrefix(name, "break-glass-"+account+"-") {
				l.account(account)
			}
		}
	}
	secrets, err := kube.CoreV1().Secrets(handshakeNamespace).List(ctx, metav1.ListOptions{LabelSelector: componentLabel + "=" + handoverComponent})
	if err != nil {
		return l, err
	}
	for _, s := range secrets.Items {
		l.secrets = append(l.secrets, s.Name)
		owner(s.Name)
	}
	jobs, err := kube.BatchV1().Jobs(handshakeNamespace).List(ctx, metav1.ListOptions{LabelSelector: startedByLabel})
	if err != nil {
		return l, err
	}
	for _, j := range jobs.Items {
		if j.Labels[startedByLabel] != w.runID {
			l.jobs = append(l.jobs, j.Name)
			owner(j.Name)
		}
	}
	slices.Sort(l.accounts)
	return l, nil
}

// String describes what was left, without any secret value.
func (l leftBehind) String() string {
	var parts []string
	if len(l.schedules) > 0 {
		parts = append(parts, "suspended: "+strings.Join(l.schedules, ", "))
	}
	if len(l.secrets) > 0 {
		parts = append(parts, fmt.Sprintf("%d hand-over Secret(s) in %s", len(l.secrets), handshakeNamespace))
	}
	if len(l.jobs) > 0 {
		parts = append(parts, "job(s) "+strings.Join(l.jobs, ", "))
	}
	return strings.Join(parts, "; ")
}

// remove deletes the jobs and the hand-over Secrets an earlier run left,
// the jobs before the Secrets.
func (w *adminWriters) remove(ctx context.Context, l leftBehind) error {
	kube, err := w.kube(ctx)
	if err != nil {
		return err
	}
	for _, name := range l.jobs {
		removeJob(ctx, kube, name)
	}
	var errs []error
	for _, name := range l.secrets {
		if err := kube.CoreV1().Secrets(handshakeNamespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

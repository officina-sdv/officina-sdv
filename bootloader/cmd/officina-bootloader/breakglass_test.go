// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

const issuedPassword = "issued-break-glass-password-canary-0123456789"

func jobManifest(account string) string {
	return fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata:
  generateName: officina-handshake-break-glass-issue-%[1]s-
  namespace: officina-handshake
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      serviceAccountName: officina-handshake
      containers:
        - name: break-glass-issue-%[1]s
          image: harbor.lab1.example.org/officina-mirror/officina-sdv/officina-handshake@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          args: [break-glass-issue, --account=%[1]s, --zone=lab1.example.org]
`, account)
}

// breakGlassLab adds the handshake's on-demand job manifests and a fake
// handshake that hands the password over through the named Secret.
type breakGlassLab struct {
	*labEnv
	jobs     []*batchv1.Job
	fail     bool
	noSecret bool
}

func newBreakGlassLab(t *testing.T) *breakGlassLab {
	t.Helper()
	b := &breakGlassLab{labEnv: newLabEnv(t, "zero-change", false)}
	if err := b.kube.Tracker().Add(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "officina-handshake-jobs", Namespace: "officina-handshake"},
		Data: map[string]string{
			"break-glass-issue-harbor.yaml":   jobManifest("harbor"),
			"break-glass-issue-keycloak.yaml": jobManifest("keycloak"),
			// The command issues only when the password can be replaced.
			"rotate-harbor-admin.yaml":         rotateJobManifest,
			"rotate-keycloak-break-glass.yaml": strings.ReplaceAll(rotateJobManifest, "rotate-harbor-admin", "rotate-keycloak-break-glass"),
		},
	}); err != nil {
		t.Fatal(err)
	}
	b.kube.PrependReactor("create", "jobs", func(a k8stesting.Action) (bool, runtime.Object, error) {
		j := a.(k8stesting.CreateAction).GetObject().(*batchv1.Job)
		b.jobs = append(b.jobs, j.DeepCopy())
		name := ""
		for _, arg := range j.Spec.Template.Spec.Containers[0].Args {
			if v, ok := strings.CutPrefix(arg, "--handover-secret="); ok {
				name = v
			}
		}
		if name != "" && !b.noSecret {
			_ = b.kube.Tracker().Add(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "officina-handshake"},
				Data: map[string][]byte{"password": []byte(issuedPassword)}})
		}
		cond := batchv1.JobComplete
		if b.fail {
			cond = batchv1.JobFailed
		}
		j.Status.Conditions = append(j.Status.Conditions, batchv1.JobCondition{Type: cond, Status: corev1.ConditionTrue})
		return false, nil, nil
	})
	b.kube.ClearActions()
	return b
}

func (b *breakGlassLab) requireNoPasswordAnywhere(r result) {
	b.t.Helper()
	if strings.Contains(r.stdout, issuedPassword) {
		b.t.Error("the password reached standard output")
	}
	if strings.Contains(b.requireOnlyAuditUploads(), issuedPassword) {
		b.t.Error("the password reached the audit bucket")
	}
	_ = filepath.WalkDir(b.state, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if data, _ := os.ReadFile(p); strings.Contains(string(data), issuedPassword) {
				b.t.Errorf("the password is in %s on the state volume", p)
			}
		}
		return nil
	})
	secrets, _ := b.kube.CoreV1().Secrets("officina-handshake").List(context.Background(), metav1.ListOptions{})
	if len(secrets.Items) != 0 {
		b.t.Errorf("hand-over Secrets left: %d", len(secrets.Items))
	}
}

// break-glass starts the issue job with a one-time Secret name, reads the
// password from that Secret, deletes the Secret and the job, and shows the
// password once on the terminal (standard error).
func TestBreakGlassHandsThePasswordOverOnce(t *testing.T) {
	for _, account := range []string{"harbor", "keycloak"} {
		t.Run(account, func(t *testing.T) {
			b := newBreakGlassLab(t)
			r := b.run("break-glass", account)
			if r.code != exitOK {
				t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
			}
			if n := strings.Count(r.stderr, issuedPassword); n != 1 {
				t.Errorf("the password appears %d times on the terminal, want once", n)
			}
			if len(b.jobs) != 1 {
				t.Fatalf("%d jobs started, want one", len(b.jobs))
			}
			j := b.jobs[0]
			args := strings.Join(j.Spec.Template.Spec.Containers[0].Args, " ")
			if j.Namespace != "officina-handshake" || !strings.Contains(args, "--account="+account) ||
				!strings.Contains(args, "--handover-secret=break-glass-"+account+"-") {
				t.Errorf("job %s/%s args %s", j.Namespace, j.Name, args)
			}
			if _, err := b.kube.BatchV1().Jobs("officina-handshake").Get(context.Background(), j.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
				t.Errorf("the issue job was not deleted: %v", err)
			}
			b.requireNoPasswordAnywhere(r)
			evs := uploadedEvents(t, b.labEnv, "deployer.break-glass")
			found := false
			for _, ev := range evs {
				if w, _ := ev["what"].(map[string]any); w["target"] == account && ev["result"] == "success" {
					found = true
				}
			}
			if !found {
				t.Errorf("no successful deployer.break-glass event with target %s in %v", account, evs)
			}
			b.requireNoServerWrite()
		})
	}
}

// A failed issue job shows nothing, leaves no Secret and exits non-zero.
func TestBreakGlassIssueFailure(t *testing.T) {
	b := newBreakGlassLab(t)
	b.fail = true
	r := b.run("break-glass", "keycloak")
	if r.code == exitOK || strings.Contains(r.stderr, issuedPassword) {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	b.requireNoPasswordAnywhere(r)
	// The issue job ran and may have set a password: its rotation follows.
	if len(b.jobs) != 2 || b.jobs[1].Spec.Template.Spec.Containers[0].Args[0] != "rotate-keycloak-break-glass" {
		t.Errorf("%d jobs after a failed issue, want the issue and the rotation of the same account", len(b.jobs))
	}

	b = newBreakGlassLab(t)
	b.noSecret = true
	if r := b.run("break-glass", "harbor"); r.code == exitOK {
		t.Error("a job that handed nothing over passed")
	}
}

// Only a verified officina-admin may issue; --unverified-identity is
// accepted for the identity provider's account only, never for the
// registry's.
func TestBreakGlassRefusals(t *testing.T) {
	b := newBreakGlassLab(t)
	b.signInRoles = []string{"officina-auditor"}
	if r := b.run("break-glass", "keycloak"); r.code != exitNotAuthorised || len(b.jobs) != 0 {
		t.Errorf("auditor: exit %d, %d jobs", r.code, len(b.jobs))
	}
	b = newBreakGlassLab(t)
	b.signInErr = fmt.Errorf("device sign-in: %w", errIdentityUnavailable)
	r := b.run("break-glass", "harbor", "--unverified-identity", "--operator", "jdoe", "--reason", "identity provider down during the repair")
	if r.code != exitNotAuthorised || len(b.jobs) != 0 || b.certCalls != 0 || len(b.ssh.Calls()) != 0 {
		t.Errorf("unverified harbor: exit %d, %d jobs, %d certificates, %d SSH calls", r.code, len(b.jobs), b.certCalls, len(b.ssh.Calls()))
	}
}

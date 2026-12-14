// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package smoke

import (
	"context"
	"errors"
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

var want = []string{
	"smoke.audit", "smoke.cluster", "smoke.evidence-worm", "smoke.foundation-only", "smoke.gitops",
	"smoke.image-scan", "smoke.install-duration", "smoke.netpol", "smoke.pss", "smoke.replan",
	"smoke.secret-age", "smoke.signatures", "smoke.sso", "smoke.sts", "smoke.tls", "smoke.versions",
}

func TestSuiteRegistersEveryCheck(t *testing.T) {
	var got []string
	for _, c := range checks.Default.BySuite(checks.SuiteSmoke) {
		got = append(got, c.Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("registered smoke checks =\n%v\nwant\n%v", got, want)
	}
	r := checks.NewRegistry()
	for _, c := range Checks() {
		if err := r.Register(c); err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
}

func TestEmptyLabIsRed(t *testing.T) {
	res, h := Run(context.Background(), &checks.Env{RunID: "01M6RUN", RepoRoot: "../../.."}, nil)
	if res.Verdict != checks.Fail || len(res.Checks) != len(want) {
		t.Fatalf("suite = %+v", res)
	}
	for _, r := range res.Checks {
		if r.Verdict == checks.Pass {
			t.Errorf("%s passed on an empty lab", r.Name)
		}
	}
	if h.Users != nil || h.Objects != nil {
		t.Errorf("hygiene ran without a cleaner: %+v", h)
	}
}

type fakeCleaner struct{ users, objects []string }

func (f fakeCleaner) DeleteUsers(context.Context, string) ([]string, error) { return f.users, nil }
func (f fakeCleaner) DeleteRunObjects(context.Context, string) ([]string, error) {
	return f.objects, errors.New("pod busy")
}
func (f fakeCleaner) DeleteCanary(context.Context) error { return nil }

func TestHygieneReportsEveryStep(t *testing.T) {
	h := Hygiene(context.Background(), fakeCleaner{users: []string{"smoke-officina-admin-01M6RUN"}, objects: []string{"Pod/a"}}, "01M6RUN")
	if len(h.Users) != 1 || len(h.Objects) != 1 || !h.Canary || len(h.Failures) != 1 {
		t.Errorf("hygiene = %+v", h)
	}
}

func TestKubeCleanerRemovesOnlyTheRunsObjects(t *testing.T) {
	label := map[string]string{RunLabel: "01M6RUN"}
	kube := labkittest.Kube(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: SmokeNamespace, Name: "probe-01m6run", Labels: label}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: SmokeNamespace, Name: "smoke-probe-server-x"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: SmokeNamespace, Name: "run-data", Labels: label}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: SmokeNamespace, Name: "other-run", Labels: map[string]string{RunLabel: "01M5OLD"}}},
	)
	h := Hygiene(context.Background(), KubeCleaner{Kube: kube}, "01M6RUN")
	if !reflect.DeepEqual(h.Objects, []string{"ConfigMap/run-data", "Pod/probe-01m6run"}) || len(h.Failures) != 0 || h.Canary {
		t.Errorf("hygiene = %+v", h)
	}
	if _, err := kube.Core.CoreV1().Pods(SmokeNamespace).Get(context.Background(), "smoke-probe-server-x", metav1.GetOptions{}); err != nil {
		t.Error("an object of the smoke application was removed")
	}
	if _, err := kube.Core.CoreV1().Secrets(SmokeNamespace).Get(context.Background(), "other-run", metav1.GetOptions{}); err != nil {
		t.Error("an object of another run was removed")
	}
}

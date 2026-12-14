// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// fakeHelm records each helm command line and answers get values with a
// fixed document.
func fakeHelm(argvs *[][]string, values string) func(ctx context.Context, name string, args ...string) *exec.Cmd {
	return func(ctx context.Context, name string, args ...string) *exec.Cmd {
		*argvs = append(*argvs, append([]string{name}, args...))
		if slices.Contains(args, "get") {
			return exec.CommandContext(ctx, "printf", "%s", values)
		}
		return exec.CommandContext(ctx, "true")
	}
}

func certManagerLock() *Lock {
	return &Lock{Components: []LockEntry{{Name: "cert-manager", Kind: "chart", Version: "v1.21.3", Source: "https://charts.jetstack.io",
		Chart: LockChart{Name: "cert-manager"}}}}
}

// A Helm value is changed by hand like an operator would: the locked chart
// and version, the release's other values kept.
func TestHelmSetValue(t *testing.T) {
	var argvs [][]string
	h := &Helm{Binary: "helm", Kubeconfig: "/run/kubeconfig", Exec: fakeHelm(&argvs, "{}")}
	rel, err := LockedRelease(certManagerLock(), "cert-manager", "cert-manager", "cert-manager")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SetValue(context.Background(), rel, "replicaCount", "3"); err != nil {
		t.Fatal(err)
	}
	want := []string{"helm", "upgrade", "cert-manager", "cert-manager", "--repo", "https://charts.jetstack.io", "--version", "v1.21.3",
		"--namespace", "cert-manager", "--kubeconfig", "/run/kubeconfig", "--reuse-values", "--set", "replicaCount=3", "--wait"}
	if len(argvs) != 1 || !slices.Equal(argvs[0], want) {
		t.Errorf("argv\n got %v\nwant %v", argvs, want)
	}
}

// A release's current value is read from helm get values.
func TestHelmValue(t *testing.T) {
	var argvs [][]string
	h := &Helm{Binary: "helm", Kubeconfig: "/k", Exec: fakeHelm(&argvs, `{"replicaCount": 2, "webhook": {"replicaCount": 3}}`)}
	rel := Release{Name: "cert-manager", Namespace: "cert-manager"}
	v, ok, err := h.Value(context.Background(), rel, "webhook.replicaCount")
	if err != nil || !ok || v != "3" {
		t.Errorf("value %q %v, err %v", v, ok, err)
	}
	if _, ok, _ := h.Value(context.Background(), rel, "missing.key"); ok {
		t.Error("a missing key was found")
	}
	if !slices.Contains(argvs[0], "-o") || !slices.Contains(argvs[0], "json") {
		t.Errorf("argv %v", argvs[0])
	}
}

func TestLockedReleaseNeedsAChart(t *testing.T) {
	if _, err := LockedRelease(certManagerLock(), "no-such-chart", "x", "y"); err == nil {
		t.Error("an unknown chart was accepted")
	}
}

// A helm failure is reported with its output, never with the kubeconfig's
// content.
func TestHelmFailure(t *testing.T) {
	h := &Helm{Binary: "helm", Kubeconfig: "/k", Exec: func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", "echo 'Error: release not found' >&2; exit 1")
	}}
	err := h.SetValue(context.Background(), Release{Name: "a", Namespace: "b", Chart: "c", Repo: "https://r", Version: "1"}, "k", "v")
	if err == nil || !strings.Contains(err.Error(), "release not found") {
		t.Errorf("err %v", err)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && strings.Contains(err.Error(), "/k\n") {
		t.Error("kubeconfig path leaked as content")
	}
}

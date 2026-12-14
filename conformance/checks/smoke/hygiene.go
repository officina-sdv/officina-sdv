// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package smoke

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// RunLabel marks every object a smoke run creates in the cluster, with the
// run's ID as value.
const RunLabel = "officina-sdv.github.io/smoke-run"

// SmokeNamespace is the namespace of the smoke application.
const SmokeNamespace = "officina-smoke"

// CanaryPath is the secret-store entry the smoke run writes and removes.
const CanaryPath = "kv/officina/smoke/canary"

// ErrNotCreated marks test data this lab does not create yet (for example
// ephemeral identity-provider users before single sign-on exists).
var ErrNotCreated = errors.New("not created on this lab")

// Cleaner removes the test data of one smoke run. Every deletion goes
// through an audited API (the Kubernetes API, the identity provider's admin
// API, the secret store); the object-locked smoke/<runId> objects in the
// evidence bucket are never touched and stay until their retention ends.
type Cleaner interface {
	// DeleteUsers removes the ephemeral users smoke-<role>-<runId>.
	DeleteUsers(ctx context.Context, runID string) ([]string, error)
	// DeleteRunObjects removes the objects labelled with the run in the
	// smoke namespace, probe pods included.
	DeleteRunObjects(ctx context.Context, runID string) ([]string, error)
	// DeleteCanary destroys every version of the canary entry.
	DeleteCanary(ctx context.Context) error
}

// HygieneResult lists what the clean-up removed and what it could not.
type HygieneResult struct {
	Users    []string `json:"users"`
	Objects  []string `json:"objects"`
	Canary   bool     `json:"canaryRemoved"`
	Failures []string `json:"failures,omitempty"`
}

// Hygiene removes the test data of a run. It continues after a failure and
// reports every one; data the lab does not create is not a failure.
func Hygiene(ctx context.Context, c Cleaner, runID string) HygieneResult {
	r := HygieneResult{Users: []string{}, Objects: []string{}}
	note := func(what string, err error) {
		if err != nil && !errors.Is(err, ErrNotCreated) {
			r.Failures = append(r.Failures, fmt.Sprintf("%s: %v", what, err))
		}
	}
	users, err := c.DeleteUsers(ctx, runID)
	r.Users = append(r.Users, users...)
	note("ephemeral users", err)
	objs, err := c.DeleteRunObjects(ctx, runID)
	r.Objects = append(r.Objects, objs...)
	note("smoke objects", err)
	err = c.DeleteCanary(ctx)
	r.Canary = err == nil
	note("canary", err)
	return r
}

// SmokeUsers lists and deletes the smoke users of the identity provider
// (labkit.SmokeAdmin on a lab with conformance enabled).
type SmokeUsers interface {
	Users(ctx context.Context) ([]string, error)
	DeleteUser(ctx context.Context, name string) error
}

// KubeCleaner removes the run's cluster objects and the run's smoke users;
// the canary needs the secret-store smoke role.
type KubeCleaner struct {
	Kube *labkit.Kube
	// Users manages the smoke users; nil where the lab has no conformance
	// client, so no smoke user was created.
	Users SmokeUsers
}

// DeleteUsers removes the run's ephemeral users, smoke-<role>-<runId>. The
// stable smoke users that the handshake creates and smoke.sso signs in as
// carry no run ID and stay.
func (k KubeCleaner) DeleteUsers(ctx context.Context, runID string) ([]string, error) {
	if k.Users == nil {
		return nil, fmt.Errorf("ephemeral users: %w", ErrNotCreated)
	}
	names, err := k.Users.Users(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	var errs []error
	for _, n := range names {
		if !strings.HasSuffix(n, "-"+runID) {
			continue
		}
		if err := k.Users.DeleteUser(ctx, n); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
			continue
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out, errors.Join(errs...)
}

// DeleteRunObjects deletes the pods, config maps and secrets labelled with
// the run in the smoke namespace.
func (k KubeCleaner) DeleteRunObjects(ctx context.Context, runID string) ([]string, error) {
	sel := metav1.ListOptions{LabelSelector: RunLabel + "=" + runID}
	core := k.Kube.Core.CoreV1()
	var out []string
	var errs []error
	pods, err := core.Pods(SmokeNamespace).List(ctx, sel)
	if err != nil {
		return nil, err
	}
	for _, p := range pods.Items {
		if err := core.Pods(SmokeNamespace).Delete(ctx, p.Name, metav1.DeleteOptions{}); err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, "Pod/"+p.Name)
	}
	cms, err := core.ConfigMaps(SmokeNamespace).List(ctx, sel)
	if err != nil {
		return out, err
	}
	for _, c := range cms.Items {
		if err := core.ConfigMaps(SmokeNamespace).Delete(ctx, c.Name, metav1.DeleteOptions{}); err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, "ConfigMap/"+c.Name)
	}
	secs, err := core.Secrets(SmokeNamespace).List(ctx, sel)
	if err != nil {
		return out, err
	}
	for _, s := range secs.Items {
		if err := core.Secrets(SmokeNamespace).Delete(ctx, s.Name, metav1.DeleteOptions{}); err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, "Secret/"+s.Name)
	}
	sort.Strings(out)
	return out, errors.Join(errs...)
}

// DeleteCanary has nothing to remove before the secret-store smoke role exists.
func (k KubeCleaner) DeleteCanary(context.Context) error {
	return fmt.Errorf("%s: %w", CanaryPath, ErrNotCreated)
}

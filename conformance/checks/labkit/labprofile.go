// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// The ConfigMap in which stage 2 records the lab's profile and target.
const (
	LabProfileNamespace = "officina-gateway"
	LabProfileName      = "lab-profile"
)

// ReadLabProfile reads the profile and the target the lab was installed
// with; ok is false on a lab without the record.
func ReadLabProfile(ctx context.Context, k *Kube) (profile, target string, ok bool, err error) {
	cm, err := k.Core.CoreV1().ConfigMaps(LabProfileNamespace).Get(ctx, LabProfileName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("read ConfigMap %s/%s: %w", LabProfileNamespace, LabProfileName, err)
	}
	return cm.Data["profile"], cm.Data["target"], true, nil
}

// LabOf returns the lab of a check run with its profile and target: as the
// runner set them, or, in the deployer's smoke suite, as the lab recorded
// them. A lab without the record is on servers.
func LabOf(ctx context.Context, env *checks.Env, k *Kube) (checks.Lab, error) {
	lab := env.Lab
	if lab.Target != "" || k == nil {
		if lab.Target == "" {
			lab.Target = checks.TargetServers
		}
		return lab, nil
	}
	profile, target, ok, err := ReadLabProfile(ctx, k)
	if err != nil {
		return lab, err
	}
	lab.Target = checks.TargetServers
	if ok {
		if lab.Profile == "" {
			lab.Profile = profile
		}
		if target != "" {
			lab.Target = target
		}
	}
	return lab, nil
}

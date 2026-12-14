// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"context"
	"slices"
	"strconv"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

// The ConfigMap that records the profile and the target of the first
// install, written at stage 2 and never overwritten.
const (
	LabProfileNamespace = LabCANamespace
	LabProfileName      = "lab-profile"
	LabProfileKey       = "profile"
	LabTargetKey        = "target"
)

// NameProfileChanged is the apply blocker of a changed profile.
const NameProfileChanged = "profile.changed"

// ProfileChangedMessage is the reason of the profile.changed blocker;
// installed is the recorded profile as plan read it.
func ProfileChangedMessage(installed string) string {
	return "profile: switching it on an installed lab needs a lab reset; restore the previous value (" +
		installed + "), or export the evidence and reset the lab with destroy to install with the new value"
}

// checkProfileSwitch compares the configured profile with the profile the
// lab was installed with. A lab without the record is fresh unless it is
// installed (ConfigMap lab-ca exists): an installed lab without the record
// was installed before the profile existed and counts as minimum. On an
// existing cluster the cluster exists before the install, so the record,
// not the cluster, tells an installed lab.
func checkProfileSwitch(ctx context.Context, o Options) (reason string, err error) {
	kube := o.Kube
	if kube == nil {
		kube = o.Cluster
	}
	if kube == nil {
		return "", nil
	}
	cms := kube.CoreV1().ConfigMaps(LabProfileNamespace)
	recorded := ""
	cm, err := cms.Get(ctx, LabProfileName, metav1.GetOptions{})
	switch {
	case err == nil:
		recorded = cm.Data[LabProfileKey]
		if !slices.Contains(config.Profiles, recorded) {
			return ProfileChangedMessage(strconv.Quote(recorded)), nil
		}
	case apierrors.IsNotFound(err):
		if _, err := cms.Get(ctx, LabCAName, metav1.GetOptions{}); apierrors.IsNotFound(err) {
			return "", nil
		} else if err != nil {
			return "", err
		}
		recorded = config.ProfileMinimum
	default:
		return "", err
	}
	if recorded == o.Config.Profile {
		return "", nil
	}
	return ProfileChangedMessage(recorded), nil
}

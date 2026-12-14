// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"context"
	"strconv"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The ConfigMap that records conformance.enabled of the first install,
// written at stage 2 and never overwritten.
const (
	LabConformanceNamespace = LabCANamespace
	LabConformanceName      = "lab-conformance"
	LabConformanceKey       = "enabled"
)

// NameConformanceChanged is the apply blocker of a changed conformance switch.
const NameConformanceChanged = "conformance.changed"

// ConformanceChangedMessage is the reason of the conformance.changed blocker;
// installed is the recorded value as plan read it.
func ConformanceChangedMessage(installed string) string {
	return "conformance.enabled: switching it on an installed lab needs a lab reset; restore the previous value (" +
		installed + "), or export the evidence and reset the lab with destroy to install with the new value"
}

// checkConformanceSwitch compares conformance.enabled with the value the lab
// was installed with. It returns the blocker reason, or "" when the lab is
// fresh or the value is unchanged. A recorded value that is neither "true"
// nor "false" blocks too: plan cannot tell how the lab was installed.
func checkConformanceSwitch(ctx context.Context, o Options) (reason string, err error) {
	if o.Kube == nil {
		return "", nil
	}
	cm, err := o.Kube.CoreV1().ConfigMaps(LabConformanceNamespace).Get(ctx, LabConformanceName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	recorded := cm.Data[LabConformanceKey]
	installed, perr := strconv.ParseBool(recorded)
	if perr != nil || (recorded != "true" && recorded != "false") {
		return ConformanceChangedMessage(strconv.Quote(recorded)), nil
	}
	if installed == o.Config.Conformance.Enabled {
		return "", nil
	}
	return ConformanceChangedMessage(recorded), nil
}

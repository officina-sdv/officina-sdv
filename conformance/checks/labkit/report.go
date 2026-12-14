// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Problems collects the reasons a check fails.
type Problems []string

// Addf records one problem.
func (p *Problems) Addf(format string, args ...any) { *p = append(*p, fmt.Sprintf(format, args...)) }

// Report returns a pass when there is no problem, else a fail whose
// observations are the problems.
func (p Problems) Report(details map[string]any) checks.Report {
	if len(p) == 0 {
		return checks.Report{Verdict: checks.Pass, Details: details}
	}
	return checks.Report{Verdict: checks.Fail, Details: details, Observations: append([]string(nil), p...)}
}

// PodReady reports whether a pod is running with its Ready condition true.
func PodReady(p corev1.Pod) bool {
	if p.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// NodeReady reports whether a node's Ready condition is true.
func NodeReady(n corev1.Node) bool {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// ControllerKind returns the kind and name of a pod's controlling owner.
func ControllerKind(p corev1.Pod) (kind, name string) {
	for _, r := range p.OwnerReferences {
		if r.Controller != nil && *r.Controller {
			return r.Kind, r.Name
		}
	}
	if len(p.OwnerReferences) > 0 {
		return p.OwnerReferences[0].Kind, p.OwnerReferences[0].Name
	}
	return "", ""
}

// Repository returns an image reference without its tag or digest.
func Repository(image string) string {
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return image
}

// Digest returns the sha256 digest of an image reference or image ID, or "".
func Digest(ref string) string {
	if i := strings.Index(ref, "sha256:"); i >= 0 && len(ref) >= i+71 {
		return ref[i : i+71]
	}
	return ""
}

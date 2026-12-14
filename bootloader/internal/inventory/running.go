// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"context"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// listPageSize bounds one page of the pod listing.
const listPageSize = 500

// ListRunning lists every container of every pod in every namespace that has
// not terminated (phase Succeeded or Failed), with the image reference of its
// spec and the image ID the kubelet reports. A terminated pod, such as a
// completed hook Job kept until the next sync, runs no image; image
// signatures of such pods are verified by their own check.
func ListRunning(ctx context.Context, kube kubernetes.Interface) ([]Running, error) {
	out := []Running{}
	opts := metav1.ListOptions{Limit: listPageSize}
	for {
		pods, err := kube.CoreV1().Pods("").List(ctx, opts)
		if err != nil {
			return nil, fmt.Errorf("list pods: %w", err)
		}
		for i := range pods.Items {
			if ph := pods.Items[i].Status.Phase; ph == corev1.PodSucceeded || ph == corev1.PodFailed {
				continue // terminated: runs nothing
			}
			out = append(out, containersOf(&pods.Items[i])...)
		}
		if pods.Continue == "" {
			break
		}
		opts.Continue = pods.Continue
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Pod != b.Pod {
			return a.Pod < b.Pod
		}
		return a.Container < b.Container
	})
	return out, nil
}

func containersOf(p *corev1.Pod) []Running {
	ids := map[string]string{}
	for _, s := range append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
		ids[s.Name] = s.ImageID
	}
	var out []Running
	for _, c := range append(append([]corev1.Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
		out = append(out, Running{Namespace: p.Namespace, Pod: p.Name, Container: c.Name, Image: c.Image, ImageID: ids[c.Name],
			Digest: digestOf(ids[c.Name])})
	}
	return out
}

// digestOf returns the sha256 digest an image ID ends with, or "" (the
// kubelet reports the image ID; no registry is asked).
func digestOf(imageID string) string {
	if i := strings.LastIndex(imageID, "sha256:"); i >= 0 {
		return imageID[i:]
	}
	return ""
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// The pre-pull DaemonSet of an existing cluster.
const (
	PrePullNamespace  = "officina-system"
	PrePullDaemonSet  = "officina-addon-prepull"
	prePullNameLabel  = "app.kubernetes.io/name"
	prePullUser       = 65532
	defaultPrePullFor = 15 * time.Minute
)

// KubePrePull pre-pulls images on every node of an existing cluster through
// Kubernetes: a short-lived DaemonSet whose pod runs Runner (one of the
// images, with a command that only waits) and mounts every other image as a
// read-only image volume, so the kubelet pulls them all and no add-on
// process starts. It returns once every node has its pod ready, and always
// deletes the DaemonSet.
type KubePrePull struct {
	Kube kubernetes.Interface
	// Runner is the image whose container keeps the pod running; it must
	// hold a sleep command.
	Runner string
	// Timeout bounds the wait for every node (15 minutes when zero);
	// Interval is the poll interval (5 s when zero).
	Timeout  time.Duration
	Interval time.Duration
}

// Run pre-pulls refs on every node.
func (p KubePrePull) Run(ctx context.Context, refs []string) (err error) {
	ds := prePullDaemonSet(p.Runner, refs)
	dsAPI := p.Kube.AppsV1().DaemonSets(PrePullNamespace)
	if derr := dsAPI.Delete(ctx, PrePullDaemonSet, metav1.DeleteOptions{}); derr != nil && !apierrors.IsNotFound(derr) {
		return fmt.Errorf("pre-pull of the add-on images: remove a left-over DaemonSet: %w", derr)
	}
	if _, err := dsAPI.Create(ctx, ds, metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("pre-pull of the add-on images: create DaemonSet %s/%s: %w", PrePullNamespace, PrePullDaemonSet, err)
	}
	defer func() {
		// Deleted with a fresh context, also when ctx was cancelled.
		dctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if derr := dsAPI.Delete(dctx, PrePullDaemonSet, metav1.DeleteOptions{}); derr != nil && !apierrors.IsNotFound(derr) {
			err = errors.Join(err, fmt.Errorf("pre-pull of the add-on images: delete DaemonSet %s/%s: %w", PrePullNamespace, PrePullDaemonSet, derr))
		}
	}()
	timeout, interval := p.Timeout, p.Interval
	if timeout == 0 {
		timeout = defaultPrePullFor
	}
	if interval == 0 {
		interval = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	var ready, desired int32
	for {
		cur, gerr := dsAPI.Get(ctx, PrePullDaemonSet, metav1.GetOptions{})
		if gerr != nil {
			return fmt.Errorf("pre-pull of the add-on images: read DaemonSet: %w", gerr)
		}
		s := cur.Status
		ready, desired = s.NumberReady, s.DesiredNumberScheduled
		if s.ObservedGeneration >= cur.Generation && desired > 0 && s.UpdatedNumberScheduled == desired && ready == desired {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("pre-pull of the add-on images: %d of %d nodes have them after %s; the add-ons were not re-pointed%s",
				ready, desired, timeout, p.waiting(ctx))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

// waiting names the nodes whose pre-pull pod is not ready, with the reason.
func (p KubePrePull) waiting(ctx context.Context) string {
	pods, err := p.Kube.CoreV1().Pods(PrePullNamespace).List(ctx, metav1.ListOptions{LabelSelector: prePullNameLabel + "=" + PrePullDaemonSet})
	if err != nil {
		return ""
	}
	var out []string
	for _, pod := range pods.Items {
		for _, cs := range append(append([]corev1.ContainerStatus{}, pod.Status.InitContainerStatuses...), pod.Status.ContainerStatuses...) {
			if w := cs.State.Waiting; w != nil {
				out = append(out, fmt.Sprintf("%s: %s %s", pod.Spec.NodeName, w.Reason, strings.TrimSpace(w.Message)))
			}
		}
	}
	if len(out) == 0 {
		return ""
	}
	sort.Strings(out)
	return "; nodes without them: " + strings.Join(out, "; ")
}

// prePullDaemonSet builds the DaemonSet: Runner as the only container, every
// other reference as an image volume.
func prePullDaemonSet(runner string, refs []string) *appsv1.DaemonSet {
	labels := map[string]string{prePullNameLabel: PrePullDaemonSet, "officina-sdv.github.io/installed-by": "officina-bootloader"}
	no, yes := false, true
	user := int64(prePullUser)
	c := corev1.Container{
		Name:            "wait",
		Image:           runner,
		ImagePullPolicy: corev1.PullIfNotPresent,
		Command:         []string{"sleep", "infinity"},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1m"), corev1.ResourceMemory: resource.MustParse("8Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("16Mi")},
		},
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: &no,
			Privileged:               &no,
			ReadOnlyRootFilesystem:   &yes,
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		},
	}
	var volumes []corev1.Volume
	seen := map[string]bool{runner: true}
	for _, ref := range refs {
		if seen[ref] {
			continue
		}
		seen[ref] = true
		name := fmt.Sprintf("image-%d", len(volumes))
		volumes = append(volumes, corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{
			Image: &corev1.ImageVolumeSource{Reference: ref, PullPolicy: corev1.PullIfNotPresent}}})
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: name, MountPath: "/prepull/" + name, ReadOnly: true})
	}
	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: PrePullDaemonSet, Namespace: PrePullNamespace, Labels: labels},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{prePullNameLabel: PrePullDaemonSet}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					AutomountServiceAccountToken: &no,
					EnableServiceLinks:           &no,
					// Every node, whatever its taints.
					Tolerations: []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   &yes,
						RunAsUser:      &user,
						RunAsGroup:     &user,
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					},
					Containers: []corev1.Container{c},
					Volumes:    volumes,
				},
			},
		},
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package pools

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Test pods of the scenario.
const (
	// PodNamespace is the namespace of the conformance scenarios' test data
	// on a test lab.
	PodNamespace = "officina-smoke"
	// TestImageEntry is the lock entry of the test image, mirrored and
	// signed by the platform key like every locked image.
	TestImageEntry = "conformance-test-image"
	mirrorProject  = "officina-mirror"
)

// LabSource drives a lab with its spare server.
type LabSource struct {
	Lab *confkit.Lab
	// Kube is the cluster; the run's when nil.
	Kube *labkit.Kube
	// Image is the test image reference; the locked test image's mirror
	// reference when empty.
	Image               string
	PodTimeout, PodPoll time.Duration
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

// Spare implements Source.
func (s *LabSource) Spare() (string, error) {
	sp, err := s.Lab.Spare()
	return sp.Name, err
}

func (s *LabSource) run(ctx context.Context, pool string, args ...string) (labkit.DeployerResult, error) {
	l, done, err := s.Lab.WithServers(len(s.Lab.Servers()), pool)
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	defer done()
	return l.Run(ctx, nil, args...)
}

// Plan implements Source.
func (s *LabSource) Plan(ctx context.Context, pool string) (labkit.DeployerResult, error) {
	return s.run(ctx, pool, "plan", "--output", "json")
}

// Apply implements Source.
func (s *LabSource) Apply(ctx context.Context, pool string) (labkit.DeployerResult, error) {
	return s.run(ctx, pool, "apply")
}

// PoolInput implements Source: documented commands read a configuration
// that lists the spare server in the pool.
func (s *LabSource) PoolInput(pool string) (confkit.DocsInput, func(), error) {
	l, done, err := s.Lab.WithServers(len(s.Lab.Servers()), pool)
	if err != nil {
		return confkit.DocsInput{}, nil, err
	}
	return confkit.DocsInput{ConfigDir: l.ConfigDir(), User: confkit.UserAdmin}, done, nil
}

// RunDocumented implements Source.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

// Node implements Source.
func (s *LabSource) Node(ctx context.Context, name string) (Node, error) {
	n, err := s.Lab.NodePool(ctx, name)
	return Node(n), err
}

// testImage returns the mirror reference of the locked test image.
func (s *LabSource) testImage() (string, error) {
	if s.Image != "" {
		return s.Image, nil
	}
	l, err := labkit.LoadLock(s.Lab.Env.RepoRoot)
	if err != nil {
		return "", needs("the locked test image " + TestImageEntry)
	}
	cfg, err := labkit.LoadLabConfig(s.Lab.Env)
	if err != nil {
		return "", err
	}
	for _, c := range l.Components {
		if c.Name == TestImageEntry && c.Kind == "image" && c.Digest != "" {
			path := c.Source
			if i := strings.Index(path, "/"); i > 0 && strings.ContainsAny(path[:i], ".:") {
				path = path[i+1:]
			}
			return "harbor." + cfg.Lab.DNSZone + "/" + mirrorProject + "/" + path + "@" + c.Digest, nil
		}
	}
	return "", needs("the locked test image " + TestImageEntry)
}

func podName(pool string, tolerate bool) string {
	if tolerate {
		return "conf-pools-" + pool + "-tolerating"
	}
	return "conf-pools-" + pool + "-untolerating"
}

// RunPod implements Source: a test pod from the signed test image, pinned
// to the pool by nodeSelector, with or without its toleration, under Pod
// Security's restricted level; it is removed afterwards.
func (s *LabSource) RunPod(ctx context.Context, pool string, tolerate bool) (Pod, error) {
	if err := labkit.RequireTestLab(s.Lab.Env); err != nil {
		return Pod{}, err
	}
	img, err := s.testImage()
	if err != nil {
		return Pod{}, err
	}
	k := s.Kube
	if k == nil {
		if k, err = s.Lab.Kube(); err != nil {
			return Pod{}, err
		}
	}
	yes, no := true, false
	uid := int64(65532)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: PodNamespace, Name: podName(pool, tolerate),
			Labels: map[string]string{"app.kubernetes.io/component": "conf-pools"}},
		Spec: corev1.PodSpec{
			NodeSelector: map[string]string{PoolLabel: pool},
			Containers: []corev1.Container{{Name: "sleeper", Image: img, SecurityContext: &corev1.SecurityContext{
				RunAsNonRoot: &yes, RunAsUser: &uid, AllowPrivilegeEscalation: &no, ReadOnlyRootFilesystem: &yes,
				Capabilities:   &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			}}},
		},
	}
	if tolerate {
		pod.Spec.Tolerations = []corev1.Toleration{{Key: PoolLabel, Operator: corev1.TolerationOpEqual, Value: pool, Effect: corev1.TaintEffectNoSchedule}}
	}
	pods := k.Core.CoreV1().Pods(PodNamespace)
	if _, err := pods.Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		return Pod{}, fmt.Errorf("start test pod %s: %w", pod.Name, err)
	}
	defer func() { _ = pods.Delete(context.WithoutCancel(ctx), pod.Name, metav1.DeleteOptions{}) }()
	timeout, poll := s.PodTimeout, s.PodPoll
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	if poll == 0 {
		poll = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		got, err := pods.Get(ctx, pod.Name, metav1.GetOptions{})
		if err != nil {
			return Pod{}, err
		}
		out := Pod{Phase: string(got.Status.Phase), Node: got.Spec.NodeName}
		if out.Phase == string(corev1.PodRunning) {
			return out, nil
		}
		evs, err := k.Core.CoreV1().Events(PodNamespace).List(ctx, metav1.ListOptions{FieldSelector: "involvedObject.name=" + pod.Name})
		if err != nil {
			return Pod{}, err
		}
		for _, e := range evs.Items {
			if e.InvolvedObject.Name == pod.Name && strings.Contains(e.Message, "untolerated taint") {
				out.UntoleratedTaint = true
				return out, nil
			}
		}
		if time.Now().After(deadline) {
			return out, nil
		}
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// Now implements Source.
func (s *LabSource) Now() time.Time { return time.Now() }

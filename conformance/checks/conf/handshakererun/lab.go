// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package handshakererun

import (
	"context"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Where the handshake runs.
const (
	HandshakeNamespace = "officina-handshake"
	RotationTemplate   = "officina-secret-rotation"
	workflowLabel      = "workflows.argoproj.io/workflow"
	syncTimeout        = 20 * time.Minute
	pollInterval       = 10 * time.Second
	defaultMaxAgeDays  = 30
)

// storageKeys are the S3 store users whose keys the storage job must never
// replace, with their entries in the secret store.
var storageKeys = map[string]string{
	"officina-audit-collector": "kv/officina/rgw/audit-collector",
	"officina-rgw-admin":       "kv/officina/rgw/admin",
}

// LabSource drives a test lab with the runner's cluster credential, its
// officina-conformance client and its metadata-only secret store role.
type LabSource struct {
	Lab *confkit.Lab
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

func listBy(selector string) metav1.ListOptions { return metav1.ListOptions{LabelSelector: selector} }

func (s *LabSource) kube() (*labkit.Kube, error) {
	if s.Lab == nil || s.Lab.Env == nil {
		return nil, needs("a test lab")
	}
	if err := labkit.RequireTestLab(s.Lab.Env); err != nil {
		return nil, err
	}
	return s.Lab.Kube()
}

// application returns the Application whose sync hooks run a job.
func application(job string) string {
	if job == "storage" {
		return "handshake-storage"
	}
	return "handshake"
}

// RunJob implements Source: a sync of the job's Application runs its hook
// jobs again; the job's output is the log of its newest pod.
func (s *LabSource) RunJob(ctx context.Context, job string) (string, error) {
	k, err := s.kube()
	if err != nil {
		return "", err
	}
	if err := labkit.SyncApplication(ctx, k, application(job), syncTimeout, pollInterval); err != nil {
		return "", err
	}
	_, logs, err := labkit.NewestPodLogs(ctx, k, HandshakeNamespace, job)
	return logs, err
}

// RunRotation implements Source: the rotation WorkflowTemplate runs as a
// Workflow; its output is the log of its pod.
func (s *LabSource) RunRotation(ctx context.Context, scope string) (string, error) {
	k, err := s.kube()
	if err != nil {
		return "", err
	}
	name, err := labkit.SubmitWorkflow(ctx, k, HandshakeNamespace, RotationTemplate, map[string]string{"scope": scope}, syncTimeout, pollInterval)
	if err != nil {
		return "", err
	}
	pods, err := k.Core.CoreV1().Pods(HandshakeNamespace).List(ctx, listBy(workflowLabel+"="+name))
	if err != nil {
		return "", err
	}
	var out strings.Builder
	for _, p := range pods.Items {
		_, logs, err := labkit.PodLogs(ctx, k, HandshakeNamespace, p.Name)
		if err != nil {
			return "", err
		}
		out.WriteString(logs)
	}
	return out.String(), nil
}

// Counts implements Source.
func (s *LabSource) Counts(ctx context.Context) (Counts, error) {
	k, err := s.kube()
	if err != nil {
		return Counts{}, err
	}
	a, err := labkit.NewSmokeAdmin(ctx, s.Lab.Env, k)
	if err != nil {
		return Counts{}, err
	}
	var c Counts
	if c.Clients, err = a.ClientCount(ctx); err != nil {
		return Counts{}, err
	}
	m, err := labkit.NewSecretMetadata(ctx, s.Lab.Env, k)
	if err != nil {
		return Counts{}, err
	}
	paths, err := m.Paths(ctx)
	if err != nil {
		return Counts{}, err
	}
	c.Secrets = len(paths)
	admin, err := labkit.RGWAdmin(ctx, k, labkit.S3Endpoint(s.Lab.Env), s.Lab.Env.HTTPClient())
	if err != nil {
		return Counts{}, err
	}
	users, err := admin.Users(ctx)
	c.Users = len(users)
	return c, err
}

// AgeStorageKeys implements Source: rotatedAt of each S3 store key goes
// back one day beyond the maximum age.
func (s *LabSource) AgeStorageKeys(ctx context.Context) error {
	k, err := s.kube()
	if err != nil {
		return err
	}
	m, err := labkit.NewSecretMetadata(ctx, s.Lab.Env, k)
	if err != nil {
		return err
	}
	at := time.Now().AddDate(0, 0, -(defaultMaxAgeDays + 1))
	for _, path := range storageKeys {
		if err := m.SetRotatedAt(ctx, path, at); err != nil {
			return err
		}
	}
	return nil
}

// StorageKeys implements Source.
func (s *LabSource) StorageKeys(ctx context.Context) (map[string]string, error) {
	k, err := s.kube()
	if err != nil {
		return nil, err
	}
	admin, err := labkit.RGWAdmin(ctx, k, labkit.S3Endpoint(s.Lab.Env), s.Lab.Env.HTTPClient())
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for uid := range storageKeys {
		keys, err := admin.AccessKeys(ctx, uid)
		if err != nil {
			return nil, err
		}
		out[uid] = strings.Join(keys, ",")
	}
	return out, nil
}

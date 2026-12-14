// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// existingClusterStage1 is stage 1 of a lab on an existing cluster: the run's
// certificate that the session holds (one CSR per run), the stage-1 add-ons,
// the unseal key on the state volume and the cluster's creation in the
// installation record.
func existingClusterStage1(s *session, l *lock.Lock) *stages.ExistingClusterStage1 {
	d, cfg, creds := s.d, s.cfg, s.d.cluster
	return &stages.ExistingClusterStage1{
		Config:     cfg,
		Credential: creds.certificate,
		Connect: func(_ context.Context, cred *identity.Credential) (kubernetes.Interface, stages.Applier, error) {
			rc, err := clientcmd.BuildConfigFromFlags("", cred.Kubeconfig)
			if err != nil {
				return nil, nil, err
			}
			kube, err := kubernetes.NewForConfig(rc)
			if err != nil {
				return nil, nil, err
			}
			return kube, stages.KubectlApplier{Kubeconfig: cred.Kubeconfig}, nil
		},
		// The add-ons with the references the cluster runs (the lab mirror
		// once stage 3 re-pointed them), compared with the cluster through the
		// credential the run already holds.
		Render: func(ctx context.Context) ([]stages.RenderedAddon, error) {
			mirror, err := stages.CurrentAddonMirror(ctx, creds.cachedClient(), cfg)
			if err != nil {
				return nil, err
			}
			return stages.RenderAddons(labAddonOptions(cfg, addonsDir, l, mirror))
		},
		Diff: liveAddonDiff(creds),
		Ready: func(ctx context.Context, kube kubernetes.Interface, cred *identity.Credential) error {
			rc, err := clientcmd.BuildConfigFromFlags("", cred.Kubeconfig)
			if err != nil {
				return err
			}
			dyn, err := dynamic.NewForConfig(rc)
			if err != nil {
				return err
			}
			return stages.WaitAddonsReady(ctx, kube, dyn, 0, 0)
		},
		State:    stages.NewInstallStateStore(d.stateDir, d.now),
		StateDir: d.stateDir,
		RunID:    creds.runID,
		Terminal: d.stdout,
	}
}

// liveAddonDiff diffs an add-on manifest against the cluster with the
// credential the run already holds; without one, every add-on of a created
// cluster is listed as an update.
func liveAddonDiff(creds *clusterCredential) func(ctx context.Context, manifest []byte) ([]byte, error) {
	return func(ctx context.Context, manifest []byte) ([]byte, error) {
		kc := creds.cachedKubeconfig()
		if kc == "" {
			return nil, stages.ErrNoLiveDiff
		}
		return stages.KubectlApplier{Kubeconfig: kc}.Diff(ctx, manifest)
	}
}

// planRunners are the sources of plan's infrastructure and GitOps diff. On
// an existing cluster, stage 1 lists its own changes; on servers, Ansible
// check mode and the add-on diff do.
func (s *session) planRunners(planDir string) (planner.Runners, error) {
	r := planner.Runners{Tofu: s.d.tofu, GitOps: s.d.gitops, PlanDir: planDir, ClusterExists: !s.fresh(), Revision: s.cfg.Git.Revision}
	if s.cfg.ExistingCluster == nil {
		r.Ansible, r.Addons = s.d.ansible, s.d.addons
		return r, nil
	}
	if s.d.stage1 != nil {
		r.Stage1 = s.d.stage1
		return r, nil
	}
	l, err := lock.Load(componentLock)
	if err != nil {
		return planner.Runners{}, err
	}
	if s.d.cluster == nil || s.d.cluster.admin == nil {
		return planner.Runners{}, errNoExistingAdmin
	}
	r.Stage1 = stage1Changes{existingClusterStage1(s, l)}
	return r, nil
}

// stage1Changes lists the existing-cluster stage's changes in plan's form.
type stage1Changes struct{ st *stages.ExistingClusterStage1 }

func (c stage1Changes) Changes(ctx context.Context) ([]planner.InfraChange, error) {
	return c.st.Changes(ctx)
}

// recordFirstPlan records the first plan of an install cycle on the state
// volume: on servers when no server has RKE2 yet, on an existing cluster
// until stage 1 has recorded the cluster's creation.
func (s *session) recordFirstPlan(ctx context.Context) error {
	store := stages.NewInstallStateStore(s.d.stateDir, s.d.now)
	if s.cfg.ExistingCluster != nil {
		st, ok, err := store.Load()
		if err != nil {
			return err
		}
		if !ok || st.LabName != s.cfg.Lab.Name || st.ClusterCreatedAt == nil {
			_, err = store.RecordPlan(s.cfg.Lab.Name, true)
		}
		return err
	}
	if !s.fresh() {
		return nil
	}
	fresh, err := stages.LabIsFresh(ctx, s.d.transport, s.addresses())
	if err != nil {
		return &exitError{code: exitEnvironment, name: "server-unreachable", msg: err.Error()}
	}
	if fresh {
		_, err = store.RecordPlan(s.cfg.Lab.Name, true)
	}
	return err
}

// lockedKubernetesMinor is the Kubernetes minor version of the locked RKE2
// release ("1.36" for v1.36.5+rke2r1).
func lockedKubernetesMinor() (string, error) {
	l, err := lock.Load(componentLock)
	if err != nil {
		return "", err
	}
	c, ok := l.Component("rke2")
	if !ok {
		return "", errors.New("the component lock has no rke2 entry")
	}
	parts := strings.SplitN(strings.TrimPrefix(c.Version, "v"), ".", 3)
	if len(parts) < 2 {
		return "", fmt.Errorf("rke2 version %q has no minor version", c.Version)
	}
	return parts[0] + "." + parts[1], nil
}

// destroyStateDelete is destroy's last step: the installation record, and on
// an existing cluster also the unseal-key directory.
func (s *session) destroyStateDelete(installState *stages.InstallStateStore) func() error {
	if s.cfg.ExistingCluster != nil {
		return stages.DeleteExistingClusterState(s.d.stateDir)
	}
	return installState.Delete
}

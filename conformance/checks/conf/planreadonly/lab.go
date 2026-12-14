// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planreadonly

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// LabSource drives a lab.
type LabSource struct {
	Lab  *confkit.Lab
	kube *labkit.Kube
	s3   *labkit.S3
}

// RunDocumented runs a documented plan.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

// Installed reports whether the lab's cluster answers.
func (s *LabSource) Installed(ctx context.Context) (bool, error) {
	k, err := s.Lab.Kube()
	var ue *checks.UnreachableError
	if errors.As(err, &ue) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	s.kube = k
	if s.s3, err = labkit.RoleS3(ctx, s.Lab.Env, k, "export-reader", time.Hour); err != nil {
		return false, err
	}
	return true, nil
}

// Snapshot takes the servers' file lists and packages and, on an installed
// lab, the cluster objects, the record keys and the unverified-run events.
func (s *LabSource) Snapshot(ctx context.Context, installed bool) (Snapshot, error) {
	snap := Snapshot{Servers: map[string]confkit.ServerSnapshot{}}
	for _, srv := range s.Lab.Servers() {
		ss, err := confkit.SnapshotServer(ctx, s.Lab.Driver, s.Lab.Remote, s.Lab.File, srv)
		if err != nil {
			return snap, err
		}
		snap.Servers[srv] = ss
	}
	var err error
	if snap.Pending, err = confkit.PendingRecords(s.Lab.StateDir()); err != nil {
		return snap, err
	}
	if !installed {
		return snap, nil
	}
	if snap.Cluster, err = confkit.SnapshotCluster(ctx, s.kube); err != nil {
		return snap, err
	}
	if snap.Records, err = s.s3.ListKeys(ctx, labkit.EvidenceBucket, "records/"+s.Lab.File.Name+"/"); err != nil {
		return snap, err
	}
	evs, err := s.kube.Core.CoreV1().Events("officina-system").List(ctx, metav1.ListOptions{FieldSelector: "reason=" + UnverifiedEvent})
	if err != nil {
		return snap, err
	}
	snap.Events = len(evs.Items)
	return snap, nil
}

// HeldLocks lists the run and state-lock Leases that still have a holder.
func (s *LabSource) HeldLocks(ctx context.Context) ([]string, error) {
	l, err := s.kube.Core.CoordinationV1().Leases("officina-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, lease := range l.Items {
		key := lease.Namespace + "/" + lease.Name
		if key != RunLease && !strings.HasPrefix(key, StateLockPrefix) {
			continue
		}
		if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity != "" {
			out = append(out, key)
		}
	}
	return out, nil
}

func (s *LabSource) installState() string {
	return filepath.Join(s.Lab.StateDir(), "install-state.json")
}

// ClearInstallState moves install-state.json to a temporary directory
// outside the state volume, so that the plan is the first of a cycle.
func (s *LabSource) ClearInstallState() error {
	data, err := os.ReadFile(s.installState())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "officina-conf-install-state-")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "install-state.json"), data, 0o600); err != nil {
		return err
	}
	return os.Remove(s.installState())
}

// FirstPlanRecorded reports whether install-state.json holds firstPlanAt.
func (s *LabSource) FirstPlanRecorded() (bool, error) {
	data, err := os.ReadFile(s.installState())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var st struct {
		FirstPlanAt *time.Time `json:"firstPlanAt"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return false, err
	}
	return st.FirstPlanAt != nil, nil
}

// PlacePendingRecord writes a pending evidence record that plan must leave
// alone; the returned function removes it.
func (s *LabSource) PlacePendingRecord() (func() error, error) {
	dir := filepath.Join(s.Lab.StateDir(), "pending-upload")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "conf-plan-readonly.json")
	body := `{"apiVersion":"evidence.officina-sdv.github.io/v1alpha1","kind":"InstallEvidenceRecord","recordId":"conf-plan-readonly"}` + "\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		return nil, err
	}
	return func() error { return os.Remove(p) }, nil
}

// BlockIdentityProvider blocks the deployer host's traffic to the identity
// provider.
func (s *LabSource) BlockIdentityProvider(ctx context.Context) (func() error, error) {
	host := "keycloak." + s.Lab.File.DNSZone
	if err := s.Lab.Driver.BlockEgress(ctx, driver.DeployerHost, host); err != nil {
		return nil, err
	}
	return func() error { return s.Lab.Driver.UnblockEgress(context.WithoutCancel(ctx), driver.DeployerHost, host) }, nil
}

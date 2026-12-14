// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// Files of a lab on an existing cluster on the deployer's state volume. The
// kind configuration mounts the unseal-key directory on every node at
// /var/lib/officina/openbao-unseal, where OpenBao's unseal-key volumes point.
const (
	ExistingClusterUnsealDir = "existing-cluster/openbao-unseal"
	UnsealKeyFile            = "unseal.key"
	// ExistingClusterResetMessage is what destroy prints instead of the
	// lab reset.
	ExistingClusterResetMessage = "the existing cluster is not reset; delete it with lab-runner kind delete"
	existingClusterHost         = "existing-cluster"
	unsealKeyDirOnNodes         = "/var/lib/officina/openbao-unseal"
	unsealStorageClass          = "officina-openbao-unseal"
)

// ExistingClusterStage1 is stage 1 on an existing cluster: no SSH and no
// Ansible. It works with the run's certificate only, the one the deployer
// obtained through the CSR API with the administrator kubeconfig; it
// applies the stage-1 add-ons with the same function as stage 1, places
// OpenBao's unseal key on the state volume once its shares are handed over,
// and records the cluster's creation.
type ExistingClusterStage1 struct {
	Config *config.Config
	// Credential returns the run's certificate, which the deployer holds
	// for the whole run; the stage submits no CSR of its own.
	Credential func(ctx context.Context) (*identity.Credential, error)
	// Connect returns the client and the applier of the run's certificate.
	Connect func(ctx context.Context, cred *identity.Credential) (kubernetes.Interface, Applier, error)
	// Ready waits for add-on APIs and rollouts using only the run's identity.
	Ready func(context.Context, kubernetes.Interface, *identity.Credential) error
	// Render renders the stage-1 add-ons with the references the cluster
	// runs; RenderAddons in production.
	Render func(ctx context.Context) ([]RenderedAddon, error)
	// Diff returns the server-side diff of an add-on manifest against the
	// cluster, empty when nothing differs. Nil when the run holds no
	// credential yet: every add-on of a created cluster is then an update.
	Diff     func(ctx context.Context, manifest []byte) ([]byte, error)
	State    *InstallStateStore
	StateDir string
	RunID    string
	// Terminal receives the hand-over notice of new unseal-key shares.
	Terminal io.Writer
}

// Number implements Stage.
func (s *ExistingClusterStage1) Number() int { return 1 }

// Name implements Stage.
func (s *ExistingClusterStage1) Name() string { return Stage1Name }

func (s *ExistingClusterStage1) unsealKeyPath() string {
	return filepath.Join(s.StateDir, ExistingClusterUnsealDir, UnsealKeyFile)
}

// Add-on change reasons.
const (
	reasonNewAddon      = "new add-on of a cluster this lab has not created yet"
	reasonAddonDiffers  = "the rendered add-on differs from the cluster"
	reasonAddonUnproven = "the cluster was not compared (no credential yet); re-applied"
)

// ErrNoLiveDiff is returned by a Diff that cannot reach the cluster yet (no
// credential): every add-on is then listed and applied.
var ErrNoLiveDiff = errors.New("no credential to compare the add-ons with the cluster")

func (s *ExistingClusterStage1) clusterCreated() bool {
	if s.State == nil {
		return false
	}
	st, ok, err := s.State.Load()
	return err == nil && ok && st.ClusterCreatedAt != nil
}

// pendingAddons returns the rendered add-ons that Apply applies, with the
// reason of each: all of them on a cluster this lab has not created yet, or
// without a live diff; otherwise only those whose rendering differs from the
// cluster.
func (s *ExistingClusterStage1) pendingAddons(ctx context.Context) ([]RenderedAddon, []string, string, error) {
	rendered, err := s.Render(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	if !s.clusterCreated() {
		return rendered, repeat(reasonNewAddon, len(rendered)), planner.ActionCreate, nil
	}
	if s.Diff == nil {
		return rendered, repeat(reasonAddonUnproven, len(rendered)), planner.ActionUpdate, nil
	}
	var out []RenderedAddon
	var reasons []string
	for _, r := range rendered {
		d, err := s.Diff(ctx, r.Manifest)
		if errors.Is(err, ErrNoLiveDiff) {
			return rendered, repeat(reasonAddonUnproven, len(rendered)), planner.ActionUpdate, nil
		}
		if err != nil {
			return nil, nil, "", fmt.Errorf("compare add-on %s with the cluster: %w", r.Name, err)
		}
		if len(bytes.TrimSpace(d)) == 0 {
			continue
		}
		out = append(out, r)
		reasons = append(reasons, reasonAddonDiffers)
	}
	return out, reasons, planner.ActionUpdate, nil
}

func repeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

// Changes lists what Apply would change: the add-ons that differ from the
// cluster, and the unseal key while it is missing.
func (s *ExistingClusterStage1) Changes(ctx context.Context) ([]planner.InfraChange, error) {
	pending, reasons, action, err := s.pendingAddons(ctx)
	if err != nil {
		return nil, err
	}
	var out []planner.InfraChange
	for i, r := range pending {
		out = append(out, planner.InfraChange{Stage: Stage1Name, Resource: "addon/" + r.Name, Action: action, Reason: reasons[i]})
	}
	if _, err := os.Stat(s.unsealKeyPath()); errors.Is(err, os.ErrNotExist) {
		out = append(out, planner.InfraChange{Stage: Stage1Name, Resource: "file/" + ExistingClusterUnsealDir + "/" + UnsealKeyFile, Action: planner.ActionCreate})
	}
	return out, nil
}

// Run implements Stage: every change must be in the run's plan first.
func (s *ExistingClusterStage1) Run(ctx context.Context, rc *RunContext) error {
	changes, err := s.Changes(ctx)
	if err != nil {
		return err
	}
	if err := admitInfra(rc, changes); err != nil {
		return err
	}
	err = s.Apply(ctx)
	recordInfra(rc, changes, err)
	return err
}

// Apply runs stage 1 on the existing cluster.
func (s *ExistingClusterStage1) Apply(ctx context.Context) error {
	if s.Ready == nil {
		return errors.New("existing-cluster stage 1 requires an add-on readiness check")
	}
	cred, err := s.Credential(ctx)
	if err != nil {
		return err
	}
	kube, applier, err := s.Connect(ctx, cred)
	if err != nil {
		return fmt.Errorf("the existing cluster with the run's certificate: %w", err)
	}
	pending, _, _, err := s.pendingAddons(ctx)
	if err != nil {
		return err
	}
	if err := ApplyAddons(ctx, applier, pending); err != nil {
		return err
	}
	if err := s.Ready(ctx, kube, cred); err != nil {
		return err
	}
	if err := s.placeUnsealKey(); err != nil {
		return err
	}
	if err := applier.ServerSideApply(ctx, UnsealVolumes(s.Config), FieldManager); err != nil {
		return fmt.Errorf("unseal key volumes: %w", err)
	}
	if s.State != nil {
		if err := s.State.MarkClusterCreated(s.Config.Lab.Name); err != nil {
			return err
		}
	}
	return nil
}

// placeUnsealKey writes the unseal key into the shared directory, only
// after its shares are in the hand-over file: PrepareUnsealKey writes the
// shares of a new key first, or rebuilds the key from existing shares.
func (s *ExistingClusterStage1) placeUnsealKey() error {
	path := s.unsealKeyPath()
	server := ServerKey{Host: existingClusterHost}
	data, err := os.ReadFile(path) //nolint:gosec // the deployer's state volume
	switch {
	case err == nil:
		server.Present, server.SHA256 = true, sha256Hex(data)
		clear(data)
	case errors.Is(err, fs.ErrPermission):
		// The lab tooling hands the key to OpenBao's user, as stage 1 does
		// on servers; the deployer then sees that it is there but cannot
		// read it, so it cannot compare it with the shares.
		if st, serr := os.Stat(path); serr == nil && st.Mode().IsRegular() {
			server.Present, server.Unverified = true, true
		} else {
			return err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	k, err := PrepareUnsealKey(UnsealKeyInput{StateDir: s.StateDir, RunID: s.RunID, Servers: []ServerKey{server},
		HandedOver: server.Present, Terminal: s.Terminal})
	if err != nil {
		return err
	}
	if k.Key == nil || server.Present {
		return nil
	}
	// The directory is mounted on every node; the key is readable by its
	// owner only.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // traversed by the secret store's user on the nodes
		return err
	}
	return os.WriteFile(path, k.Key, 0o400)
}

// UnsealVolumes returns the StorageClass and the static local volumes of
// OpenBao's unseal key, one per node of the existing cluster, as stage 1
// writes them on servers.
func UnsealVolumes(cfg *config.Config) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata:\n  name: %s\nprovisioner: kubernetes.io/no-provisioner\n"+
		"volumeBindingMode: WaitForFirstConsumer\nreclaimPolicy: Retain\n", unsealStorageClass)
	if cfg.ExistingCluster == nil {
		return []byte(b.String())
	}
	for _, d := range cfg.ExistingCluster.CephDevices {
		fmt.Fprintf(&b, "---\napiVersion: v1\nkind: PersistentVolume\nmetadata:\n  name: openbao-unseal-%s\n  labels:\n    app.kubernetes.io/part-of: officina-sdv\n"+
			"spec:\n  capacity:\n    storage: 1Mi\n  accessModes:\n    - ReadWriteOnce\n  persistentVolumeReclaimPolicy: Retain\n"+
			"  storageClassName: %s\n  local:\n    path: %s\n  nodeAffinity:\n    required:\n      nodeSelectorTerms:\n"+
			"        - matchExpressions:\n            - key: kubernetes.io/hostname\n              operator: In\n              values:\n                - %s\n",
			d.Node, unsealStorageClass, unsealKeyDirOnNodes, d.Node)
	}
	return []byte(b.String())
}

// ExistingClusterReset is destroy's reset step on an existing cluster: it
// changes nothing on the cluster and says how to remove it.
func ExistingClusterReset(w io.Writer) func(ctx context.Context) error {
	return func(context.Context) error {
		_, err := fmt.Fprintln(w, ExistingClusterResetMessage)
		return err
	}
}

// DeleteExistingClusterState is destroy's last step on an existing
// cluster: it deletes the installation record and the unseal-key directory.
func DeleteExistingClusterState(stateDir string) func() error {
	return func() error {
		if err := os.Remove(filepath.Join(stateDir, InstallStateFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return os.RemoveAll(filepath.Join(stateDir, "existing-cluster"))
	}
}

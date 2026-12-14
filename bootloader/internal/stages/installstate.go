// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// InstallStateFile is the install state on the deployer's state volume.
const InstallStateFile = "install-state.json"

// rke2Probe is a read-only command that exits 0 when RKE2 is installed.
const rke2Probe = "test -e /etc/rancher/rke2/config.yaml -o -d /var/lib/rancher/rke2/server"

// InstallState marks the steps of one install cycle. It holds no secret.
type InstallState struct {
	LabName          string     `json:"labName"`
	FirstPlanAt      *time.Time `json:"firstPlanAt,omitempty"`
	ClusterCreatedAt *time.Time `json:"clusterCreatedAt,omitempty"`
	// IdentityProviderAt is when stage 4 confirmed that the identity
	// provider signs the deployer's operators in.
	IdentityProviderAt *time.Time `json:"identityProviderAt,omitempty"`
	InstalledAt        *time.Time `json:"installedAt,omitempty"`
	// VerifiedExport is the export a destroy verified and completed with
	// its destroy event, recorded just before the reset; only a destroy
	// repeated after a failed reset reads it.
	VerifiedExport *VerifiedExport `json:"verifiedExport,omitempty"`
}

// VerifiedExport names a verified export at its target.
type VerifiedExport struct {
	// Target is the --export-to target as destroy names it.
	Target string `json:"target"`
	// Root is the export directory below the target.
	Root           string    `json:"root"`
	ManifestSha256 string    `json:"manifestSha256"`
	ExportedAt     time.Time `json:"exportedAt"`
}

// MarkExported records the verified export of a destroy of the lab; the
// export time is now.
func (s *InstallStateStore) MarkExported(labName string, v VerifiedExport) error {
	st, ok, err := s.Load()
	if err != nil {
		return err
	}
	if ok && st.LabName != labName {
		return fmt.Errorf("%s belongs to lab %q, not %q", s.path(), st.LabName, labName)
	}
	if !ok {
		st = &InstallState{LabName: labName}
	}
	v.ExportedAt = *s.stamp()
	st.VerifiedExport = &v
	return s.write(st)
}

// InstallStateStore reads and writes install-state.json. Writes are atomic:
// a temporary file in the same directory, fsync, rename, fsync of the
// directory.
type InstallStateStore struct {
	dir string
	now func() time.Time
}

// NewInstallStateStore returns the store in the state directory dir.
func NewInstallStateStore(dir string, now func() time.Time) *InstallStateStore {
	if now == nil {
		now = time.Now
	}
	return &InstallStateStore{dir: dir, now: now}
}

func (s *InstallStateStore) path() string { return filepath.Join(s.dir, InstallStateFile) }

func (s *InstallStateStore) stamp() *time.Time {
	t := s.now().UTC().Truncate(time.Second)
	return &t
}

// Load returns the stored state; ok is false when there is none.
func (s *InstallStateStore) Load() (st *InstallState, ok bool, err error) {
	data, err := os.ReadFile(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	st = &InstallState{}
	if err := json.Unmarshal(data, st); err != nil {
		return nil, false, fmt.Errorf("%s is not valid JSON: %w", s.path(), err)
	}
	return st, true, nil
}

// RecordPlan records a plan. On a fresh lab (no RKE2 on any server) it starts
// a new install cycle with firstPlanAt set to now, unless the stored state
// already belongs to the same fresh cycle. On an installed lab it changes
// nothing.
func (s *InstallStateStore) RecordPlan(labName string, fresh bool) (*InstallState, error) {
	st, ok, err := s.Load()
	if err != nil {
		return nil, err
	}
	if !fresh {
		if !ok {
			return &InstallState{LabName: labName}, nil
		}
		return st, nil
	}
	if ok && st.LabName == labName && st.FirstPlanAt != nil && st.ClusterCreatedAt == nil &&
		st.IdentityProviderAt == nil && st.InstalledAt == nil {
		return st, nil
	}
	st = &InstallState{LabName: labName, FirstPlanAt: s.stamp()}
	return st, s.write(st)
}

// MarkClusterCreated sets clusterCreatedAt once (stage 1).
func (s *InstallStateStore) MarkClusterCreated(labName string) error {
	return s.mark(labName, func(st *InstallState) **time.Time { return &st.ClusterCreatedAt })
}

// MarkIdentityProvider sets identityProviderAt once (stage 4, once the
// identity provider answers a device sign-in request of the deployer).
func (s *InstallStateStore) MarkIdentityProvider(labName string) error {
	return s.mark(labName, func(st *InstallState) **time.Time { return &st.IdentityProviderAt })
}

// IdentityProviderExists reports whether the lab's identity provider exists:
// from then on every command signs its operator in. A lab installed before
// the identity provider was recorded has one too.
func (st *InstallState) IdentityProviderExists() bool {
	return st != nil && (st.IdentityProviderAt != nil || st.InstalledAt != nil)
}

// MarkInstalled sets installedAt once (stage 5, after a passing smoke check).
func (s *InstallStateStore) MarkInstalled(labName string) error {
	return s.mark(labName, func(st *InstallState) **time.Time { return &st.InstalledAt })
}

func (s *InstallStateStore) mark(labName string, field func(*InstallState) **time.Time) error {
	st, ok, err := s.Load()
	if err != nil {
		return err
	}
	if !ok || st.LabName != labName {
		st = &InstallState{LabName: labName}
	}
	f := field(st)
	if *f != nil {
		return nil
	}
	*f = s.stamp()
	return s.write(st)
}

// Delete removes the state (destroy). A missing file is not an error.
func (s *InstallStateStore) Delete() error {
	err := os.Remove(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(s.dir)
}

func (s *InstallStateStore) write(st *InstallState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return WriteFileAtomic(s.path(), data, 0o600)
}

// WriteFileAtomic replaces path with data: a temporary file in the same
// directory is written, fsynced and renamed over path, then the directory is
// fsynced.
func WriteFileAtomic(path string, data []byte, mode fs.FileMode) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the deployer's own state directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// LabIsFresh reports whether no server has RKE2 installed. It only reads; an
// unreachable server is an error, never taken as fresh.
func LabIsFresh(ctx context.Context, t remote.Transport, hosts []string) (bool, error) {
	fresh := true
	for _, h := range hosts {
		res, err := t.Run(ctx, h, rke2Probe, nil)
		if err != nil {
			return false, fmt.Errorf("probe RKE2 on %s: %w", h, err)
		}
		if res.ExitCode == 0 {
			fresh = false
		}
	}
	return fresh, nil
}

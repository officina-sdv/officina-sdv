// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package interrupted

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// LabSource drives a lab. Killing the deployer at a fault point and
// rebooting a server at a stage need the fault points of the lab driver;
// until it has them, Interrupt reports ErrUnavailable.
type LabSource struct {
	Lab *confkit.Lab
	// moved is where MoveHandoverAway put the hand-over files.
	moved string
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

func (s *LabSource) handoverDir() string { return filepath.Join(s.Lab.StateDir(), "handover") }

// ResetToEmpty implements Source: every server back to the empty snapshot,
// and a state volume without the previous install's state.
func (s *LabSource) ResetToEmpty(ctx context.Context) error {
	if s.Lab.File == nil || s.Lab.File.Snapshot == "" {
		return needs("the empty snapshot of the lab file")
	}
	for _, srv := range s.Lab.Servers() {
		if err := s.Lab.Driver.RevertSnapshot(ctx, srv, s.Lab.File.Snapshot); err != nil {
			return err
		}
	}
	return os.Remove(filepath.Join(s.Lab.StateDir(), "install-state.json"))
}

// faultVar is the deployer's fault point variable, honoured on labs with
// conformance.enabled.
const faultVar = "OFFICINA_CONFORMANCE_FAULT"

// killedExit is the exit status of a deployer ended at its fault point.
const killedExit = 137

// Interrupt implements Source: apply runs with the fault point set and must
// end there, as a killed run does.
func (s *LabSource) Interrupt(ctx context.Context, at FaultPoint) error {
	res, err := s.Lab.WithEnv(faultVar+"="+string(at)).Run(ctx, nil, "apply")
	if err != nil {
		return err
	}
	if res.ExitCode != killedExit {
		return fmt.Errorf("apply was not stopped at the fault point %s (exit %d); the lab needs conformance.enabled", at, res.ExitCode)
	}
	return nil
}

// RebootDuringStage1 implements Source: apply runs, and the second server
// is rebooted as soon as the deployer announces stage 1.
func (s *LabSource) RebootDuringStage1(ctx context.Context) (labkit.DeployerResult, error) {
	servers := s.Lab.Servers()
	if len(servers) < 2 {
		return labkit.DeployerResult{}, fmt.Errorf("the lab file names %d servers", len(servers))
	}
	announce := "fault point " + string(InStage(1)) + " reached"
	rebooted := false
	var rebootErr error
	res, err := s.Lab.RunStream(ctx, func(line string) {
		if rebooted || !strings.Contains(line, announce) {
			return
		}
		rebooted = true
		rebootErr = s.Lab.Driver.Reboot(ctx, servers[1])
	}, "apply")
	if err != nil {
		return res, err
	}
	if rebootErr != nil {
		return res, rebootErr
	}
	if !rebooted {
		return res, fmt.Errorf("the deployer announced no stage 1 (%q); the lab needs conformance.enabled", announce)
	}
	return res, nil
}

// Apply implements Source.
func (s *LabSource) Apply(ctx context.Context, recoveryShares []string) (labkit.DeployerResult, error) {
	if len(recoveryShares) == 0 {
		return s.Lab.Run(ctx, nil, "apply")
	}
	return s.Lab.RunPTY(ctx, strings.Join(recoveryShares, "\n")+"\n", "apply")
}

// HandoverFiles implements Source.
func (s *LabSource) HandoverFiles() ([]string, error) {
	files, err := confkit.StateFiles(s.handoverDir())
	sort.Strings(files)
	return files, err
}

// HandoverShares implements Source.
func (s *LabSource) HandoverShares() (confkit.Shares, error) {
	return confkit.ReadShares(s.Lab.StateDir())
}

// MoveHandoverAway implements Source.
func (s *LabSource) MoveHandoverAway() ([]string, error) {
	shares, err := confkit.ReadShares(s.Lab.StateDir())
	if err != nil {
		return nil, err
	}
	if s.moved, err = os.MkdirTemp("", "officina-conf-handover-"); err != nil {
		return nil, err
	}
	dst := filepath.Join(s.moved, "handover")
	if err := os.Mkdir(dst, 0o700); err != nil {
		return nil, err
	}
	files, err := s.HandoverFiles()
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if err := os.Rename(filepath.Join(s.handoverDir(), f), filepath.Join(dst, filepath.Base(f))); err != nil {
			return nil, err
		}
	}
	return shares.Recovery, nil
}

// ReinitEvents implements Source: the deployer's audit events, read with
// the runner's conformance-writer role.
func (s *LabSource) ReinitEvents(ctx context.Context) (int, error) {
	k, err := s.Lab.Kube()
	if err != nil {
		return 0, err
	}
	s3, err := labkit.RoleS3(ctx, s.Lab.Env, k, "conformance-writer", 15*time.Minute)
	if err != nil {
		return 0, err
	}
	keys, err := s3.ListKeys(ctx, labkit.AuditBucket, "audit/deployer/")
	if err != nil {
		return 0, err
	}
	var batches [][]byte
	for _, key := range keys {
		o, err := s3.Get(ctx, labkit.AuditBucket, key, "")
		if err != nil {
			return 0, err
		}
		batches = append(batches, o.Body)
	}
	return labkit.CountActions(batches, ReinitAction), nil
}

// RecoverUnsealKey implements Source.
func (s *LabSource) RecoverUnsealKey(ctx context.Context) (labkit.DeployerResult, error) {
	shares, err := confkit.ReadShares(s.Lab.StateDir())
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	if s.moved != "" {
		moved, err := confkit.ReadShares(s.moved)
		if err == nil {
			shares.UnsealKey = append(shares.UnsealKey, moved.UnsealKey...)
		}
	}
	if len(shares.UnsealKey) < 3 {
		return labkit.DeployerResult{}, fmt.Errorf("the hand-over files hold %d unseal-key share(s), want three", len(shares.UnsealKey))
	}
	return s.Lab.RunPTY(ctx, strings.Join(shares.UnsealKey[:3], "\n")+"\n", "recover-unseal-key")
}

// Smoke implements Source.
func (s *LabSource) Smoke(ctx context.Context) (bool, error) {
	ok, _, err := confkit.WaitSmoke(ctx, s.Lab, 30*time.Minute, time.Minute)
	return ok, err
}

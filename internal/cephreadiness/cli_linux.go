// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
)

// CLI reads Ceph through a dedicated client. Configuration and keyring are mounted files.
// It does not create credentials or permit arbitrary Ceph command selection.
type CLI struct {
	Binary      string
	ConfigPath  string
	KeyringPath string
	// Run substitutes command execution in controlled fixtures.
	Run func(context.Context, string, []string) ([]byte, error)
}

// Sample runs a fixed, sequential observation within one shared deadline.
func (c CLI) Sample(ctx context.Context) (Sample, error) {
	if c.Binary == "" || c.ConfigPath == "" || c.KeyringPath == "" {
		return Sample{}, errors.New("missing Ceph command configuration")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(SampleDeadlineSeconds)*time.Second)
	defer cancel()
	run := c.Run
	if run == nil {
		run = capture
	}
	start := time.Now()
	sample := Sample{StartedAt: start.Unix()}
	dest := []*[]byte{&sample.Before, &sample.Status, &sample.After}
	for i, command := range [][]string{{"osd", "dump"}, {"status"}, {"osd", "dump"}} {
		if ctx.Err() != nil {
			return Sample{}, errors.New("ceph observation deadline exceeded")
		}
		args := []string{"--conf", c.ConfigPath, "--keyring", c.KeyringPath, "--name", "client.officina-readiness", "--format=json"}
		data, err := run(ctx, c.Binary, append(args, command...))
		if err != nil || len(data) > MaxOutputBytes {
			return Sample{}, errors.New("ceph observation command failed")
		}
		*dest[i] = data
	}
	if ctx.Err() != nil || time.Since(start) > time.Duration(SampleDeadlineSeconds)*time.Second {
		return Sample{}, errors.New("ceph observation deadline exceeded")
	}
	sample.CompletedAt = time.Now().Unix()
	return sample, nil
}

type boundedCapture struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
	cancel   context.CancelFunc
}

func (w *boundedCapture) Write(b []byte) (int, error) {
	if len(b) > w.limit-w.buf.Len() {
		w.exceeded = true
		w.cancel()
		return 0, errors.New("command output exceeds bound")
	}
	return w.buf.Write(b)
}

func capture(ctx context.Context, binary string, args []string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &boundedCapture{limit: MaxOutputBytes, cancel: cancel}
	stderr := &boundedCapture{limit: 64 << 10, cancel: cancel}
	cmd := exec.CommandContext(ctx, binary, args...)
	// Kill the command group on cancellation and after waiting. WaitDelay alone
	// closes inherited pipes but does not kill descendants of an exited parent.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	cmd.Stdout = out
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, errors.New("ceph command failed to start")
	}
	defer func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }()
	if err := cmd.Wait(); err != nil || ctx.Err() != nil || out.exceeded || stderr.exceeded {
		return nil, errors.New("ceph command failed or exceeded bounds")
	}
	return out.buf.Bytes(), nil
}

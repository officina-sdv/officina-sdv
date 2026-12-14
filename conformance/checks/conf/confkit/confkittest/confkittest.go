// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package confkittest provides fakes of the deployer and the lab driver for
// the unit tests of the conformance scenarios.
package confkittest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// Commands is a fake deployer: Handler answers every command.
type Commands struct {
	mu      sync.Mutex
	Calls   [][]string
	Handler func(args []string, stdin string) labkit.DeployerResult
}

// Run records the command and returns the handler's result.
func (c *Commands) Run(_ context.Context, stdin io.Reader, args ...string) (labkit.DeployerResult, error) {
	in := ""
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		in = string(b)
	}
	c.mu.Lock()
	c.Calls = append(c.Calls, append([]string{}, args...))
	h := c.Handler
	c.mu.Unlock()
	if h == nil {
		return labkit.DeployerResult{}, nil
	}
	return h(args, in), nil
}

// Commands returns the first word of every recorded command.
func (c *Commands) Commands() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, a := range c.Calls {
		if len(a) > 0 {
			out = append(out, a[0])
		}
	}
	return out
}

// JSON encodes a value for a fake command output.
func JSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Result is a command result with an exit status and standard output.
func Result(exit int, stdout any) labkit.DeployerResult {
	var out []byte
	switch v := stdout.(type) {
	case nil:
	case string:
		out = []byte(v)
	case []byte:
		out = v
	default:
		out = JSON(v)
	}
	return labkit.DeployerResult{ExitCode: exit, Stdout: out}
}

// Driver is a fake lab driver that records every call.
type Driver struct {
	mu    sync.Mutex
	Calls []string
	Files map[string][]driver.FileEntry // server -> listing
	Err   map[string]error              // operation -> error
}

func (d *Driver) record(op string, args ...any) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	parts := []string{op}
	for _, a := range args {
		parts = append(parts, fmt.Sprint(a))
	}
	d.Calls = append(d.Calls, strings.Join(parts, " "))
	return d.Err[op]
}

// Called reports whether a call with this prefix was recorded.
func (d *Driver) Called(prefix string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.Calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// SkewClock records the call.
func (d *Driver) SkewClock(_ context.Context, s string, o time.Duration) error {
	return d.record("SkewClock", s, o)
}

// StopTimeService records the call.
func (d *Driver) StopTimeService(_ context.Context, s string) error {
	return d.record("StopTimeService", s)
}

// StartTimeService records the call.
func (d *Driver) StartTimeService(_ context.Context, s string) error {
	return d.record("StartTimeService", s)
}

// DeleteFile records the call.
func (d *Driver) DeleteFile(_ context.Context, s, f string) error {
	return d.record("DeleteFile", s, f)
}

// Reboot records the call.
func (d *Driver) Reboot(_ context.Context, s string) error { return d.record("Reboot", s) }

// ListFiles returns the configured listing.
func (d *Driver) ListFiles(_ context.Context, s string, _ ...string) ([]driver.FileEntry, error) {
	if err := d.record("ListFiles", s); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.Files[s], nil
}

// BlockEgress records the call.
func (d *Driver) BlockEgress(_ context.Context, h, t string) error {
	return d.record("BlockEgress", h, t)
}

// UnblockEgress records the call.
func (d *Driver) UnblockEgress(_ context.Context, h, t string) error {
	return d.record("UnblockEgress", h, t)
}

// PowerOff records the call.
func (d *Driver) PowerOff(_ context.Context, s string) error { return d.record("PowerOff", s) }

// PowerOn records the call.
func (d *Driver) PowerOn(_ context.Context, s string) error { return d.record("PowerOn", s) }

// PowerCycle records the call.
func (d *Driver) PowerCycle(_ context.Context, s string) error { return d.record("PowerCycle", s) }

// RevertSnapshot records the call.
func (d *Driver) RevertSnapshot(_ context.Context, s, n string) error {
	return d.record("RevertSnapshot", s, n)
}

var _ driver.Driver = (*Driver)(nil)

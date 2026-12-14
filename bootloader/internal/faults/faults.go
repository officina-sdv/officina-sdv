// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package faults holds the fault points of a test lab: on a lab with
// conformance.enabled the deployer announces each point it reaches on
// standard error ("fault point <name> reached"), and ends abruptly, like a
// killed process, at the point named by OFFICINA_CONFORMANCE_FAULT. The
// conformance scenarios use them to interrupt a run at a known place. On
// any other lab the variable is ignored and nothing is announced.
package faults

import (
	"fmt"
	"io"
	"os"
)

// EnvVar names the fault point at which a test lab's deployer stops.
const EnvVar = "OFFICINA_CONFORMANCE_FAULT"

// killedExit is the exit status of a process ended by SIGKILL.
const killedExit = 137

// Stage returns the fault point at the start of a stage.
func Stage(n int) string { return fmt.Sprintf("stage-%d", n) }

// Points are the fault points of one run.
type Points struct {
	enabled bool
	target  string
	ignored bool
	out     io.Writer
	// Kill ends the run at its target point; by default the process exits
	// at once with status 137, without running deferred clean-up, as a kill
	// would.
	Kill func(point string)
}

// New returns the fault points of a run; enabled is the lab's
// conformance.enabled.
func New(enabled bool, getenv func(string) string, out io.Writer) *Points {
	target := getenv(EnvVar)
	p := &Points{enabled: enabled, out: out, Kill: func(string) { os.Exit(killedExit) }}
	if enabled {
		p.target = target
	} else {
		p.ignored = target != ""
	}
	return p
}

// Reach announces a point on a test lab and ends the run when it is the
// target.
func (p *Points) Reach(point string) {
	if p == nil || !p.enabled {
		return
	}
	if p.out != nil {
		_, _ = fmt.Fprintf(p.out, "fault point %s reached\n", point)
	}
	if point == p.target && p.Kill != nil {
		p.Kill(point)
	}
}

// Target returns the point at which the run stops ("" for none).
func (p *Points) Target() string {
	if p == nil {
		return ""
	}
	return p.target
}

// Ignored reports a fault variable set on a lab without conformance.enabled.
func (p *Points) Ignored() bool { return p != nil && p.ignored }

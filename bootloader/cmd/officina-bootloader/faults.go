// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/faults"
)

// faultPoints returns the fault points of a run: honoured only on a lab
// with conformance.enabled; elsewhere a set variable is ignored, which the
// deployer says once.
func faultPoints(cfg *config.Config, getenv func(string) string, stderr io.Writer) *faults.Points {
	p := faults.New(cfg.Conformance.Enabled, getenv, stderr)
	if p.Ignored() {
		_, _ = fmt.Fprintf(stderr, "officina-bootloader: %s is ignored: the lab does not have conformance.enabled\n", faults.EnvVar)
	}
	return p
}

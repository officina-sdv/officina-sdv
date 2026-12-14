// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
)

// runVersions prints the component manifest of the running lab: every
// locked component with its version and digest, the deployer itself, the
// running containers and every deviation from the lock (exit 5 when there
// is one). It reads only: no run lock and no write on a server, in the
// cluster or in the object store apart from its audit event.
func runVersions(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
	s, err := startSession(ctx, d, g, self, "versions")
	if err != nil {
		return err
	}
	defer s.spoolEvents()
	if s.fresh() {
		return &exitError{code: exitEnvironment, name: "no-cluster", msg: "the lab has no cluster yet"}
	}
	pub, err := s.signingKeyPEM(ctx)
	if err != nil {
		return &exitError{code: exitEnvironment, name: "manifest", msg: err.Error()}
	}
	m, err := s.manifest(ctx, pub)
	if err != nil {
		return &exitError{code: exitEnvironment, name: "manifest", msg: err.Error()}
	}
	s.events = append(s.events, s.run.Action(s.d.now(), "deployer.versions", audit.ResultSuccess,
		map[string]any{"components": len(m.Components), "deviations": len(m.Deviations)}))
	if g.output == "json" {
		enc := json.NewEncoder(s.d.stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(m); err != nil {
			return &exitError{code: exitInternal, name: "output", msg: err.Error()}
		}
	} else {
		var b strings.Builder
		for _, c := range m.Components {
			fmt.Fprintf(&b, "%-40s %-8s %-28s %s\n", c.Name, c.Kind, c.Version, c.Digest)
		}
		fmt.Fprintf(&b, "%d component(s), %d running container(s), %d deviation(s)\n", len(m.Components), len(m.Running), len(m.Deviations))
		for _, dv := range m.Deviations {
			fmt.Fprintf(&b, "deviation: %s (%s)\n", dv.Image, dv.Reason)
		}
		if _, err := fmt.Fprint(s.d.stdout, b.String()); err != nil {
			return &exitError{code: exitInternal, name: "output", msg: err.Error()}
		}
	}
	if len(m.Deviations) > 0 {
		return &exitError{code: exitSmokeOrDeviation, name: "deviations", msg: fmt.Sprintf("%d deviation(s) from the component lock", len(m.Deviations)), quiet: g.output == "json"}
	}
	return nil
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

// On an existing cluster there is no server to pre-pull on over SSH, so the
// re-point gets the Kubernetes pre-pull; on servers it keeps the SSH
// pre-pull and gets none.
func TestStage3RepointPrePullsThroughKubernetesOnAnExistingCluster(t *testing.T) {
	f := newStage3Fixture(t)
	w, _ := f.wiring()
	if err := w.repoint(f.ctx); err != nil {
		t.Fatal(err)
	}
	if o := f.repoints[0]; o.PrePull != nil || len(o.Nodes) == 0 {
		t.Errorf("servers: pre-pull nodes %v, Kubernetes pre-pull set %t; want the SSH pre-pull only", o.Nodes, o.PrePull != nil)
	}

	f = newStage3Fixture(t)
	f.cfg.Servers = nil
	f.cfg.ExistingCluster = &config.ExistingCluster{}
	w, _ = f.wiring()
	if err := w.repoint(f.ctx); err != nil {
		t.Fatal(err)
	}
	if o := f.repoints[0]; o.PrePull == nil || len(o.Nodes) != 0 {
		t.Errorf("existing cluster: pre-pull nodes %v, Kubernetes pre-pull set %t; want the Kubernetes pre-pull", o.Nodes, o.PrePull != nil)
	}
}

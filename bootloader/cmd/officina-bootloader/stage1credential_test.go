// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

// apply's stage 1 on an existing cluster takes the run's one-hour
// certificate that the session already holds (preflight obtained it), so an
// apply submits one CSR, not two.
func TestExistingClusterStage1UsesTheSessionCertificate(t *testing.T) {
	repoLayout(t)
	cfg, root := existingLab(t)
	d := deps{fsRoot: root, stateDir: t.TempDir()}
	if err := wire(&d, cfg, s3RunID); err != nil {
		t.Fatal(err)
	}
	held := &identity.Credential{Kubeconfig: filepath.Join(root, "run/secrets/officina/kubeconfig"), NotAfter: time.Now().Add(time.Hour)}
	obtained := 0
	d.cluster.obtain = func(context.Context) (*identity.Credential, error) {
		obtained++
		return held, nil
	}
	s := &session{d: d, cfg: cfg, runID: s3RunID}
	// The session's client first, as preflight uses it.
	if _, err := d.kube(context.Background()); err != nil {
		t.Fatal(err)
	}
	l, err := lock.Load(componentLock)
	if err != nil {
		t.Fatal(err)
	}
	st1 := existingClusterStage1(s, l)
	if st1.Credential == nil {
		t.Fatal("stage 1 has no source for the run's certificate")
	}
	got, err := st1.Credential(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != held || obtained != 1 {
		t.Errorf("stage 1 credential %+v after %d requests, want the session's %+v after one", got, obtained, held)
	}
}

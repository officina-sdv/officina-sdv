// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// Stage 1 on an existing cluster works with the run's certificate that the
// deployer already holds: it asks for it once and submits no CSR itself.
func TestExistingClusterStage1ReusesTheRunCertificate(t *testing.T) {
	f := newExistingClusterFixture(t)
	held := &identity.Credential{Kubeconfig: filepath.Join(f.runDir, "kubeconfig"), NotAfter: time.Now().Add(time.Hour)}
	calls := 0
	f.stage.Credential = func(context.Context) (*identity.Credential, error) {
		calls++
		return held, nil
	}
	if err := f.stage.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("run certificate asked for %d times, want once", calls)
	}
	if f.cred != held {
		t.Errorf("stage 1 connected with %+v, want the run's certificate %+v", f.cred, held)
	}
	csrs, err := f.admin.CertificatesV1().CertificateSigningRequests().List(context.Background(), metav1.ListOptions{})
	if err != nil || len(csrs.Items) != 0 {
		t.Errorf("CSRs %d (%v), want none from stage 1", len(csrs.Items), err)
	}
}

// Without the run's certificate stage 1 changes nothing.
func TestExistingClusterStage1StopsWithoutTheRunCertificate(t *testing.T) {
	f := newExistingClusterFixture(t)
	refused := errors.New("certificate refused")
	f.stage.Credential = func(context.Context) (*identity.Credential, error) { return nil, refused }
	if err := f.stage.Apply(context.Background()); !errors.Is(err, refused) {
		t.Fatalf("Apply: %v, want %v", err, refused)
	}
	if len(f.applier.applied) != 0 || f.cred != nil {
		t.Errorf("applied %d manifests with %+v", len(f.applier.applied), f.cred)
	}
	if _, err := os.Stat(filepath.Join(f.stateDir, stages.ExistingClusterUnsealDir, stages.UnsealKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unseal key written: %v", err)
	}
}

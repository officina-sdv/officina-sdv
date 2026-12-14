// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// Once stage 4 recorded the identity provider, every command signs its
// operator in, although no smoke run has passed yet.
func TestSignInOnceTheIdentityProviderIsRecorded(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "fresh", true)
	cfg := labConfig(t)
	state := t.TempDir()
	d := deps{fsRoot: e.root, transport: e.ssh, stateDir: state}
	if err := wire(&d, cfg, s3RunID); err != nil {
		t.Fatal(err)
	}
	if d.installed() {
		t.Fatal("a lab without install state signs its operator in")
	}
	if err := os.WriteFile(filepath.Join(state, stages.InstallStateFile),
		[]byte(`{"labName":"`+cfg.Lab.Name+`","firstPlanAt":"2026-11-25T08:00:00Z","identityProviderAt":"2026-11-25T12:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !d.installed() {
		t.Error("a lab with a recorded identity provider and no passing smoke run does not sign its operator in")
	}
}

// Stage 4 records the identity provider only when it answers a device
// sign-in request of the deployer's client.
func TestStage4RecordsTheIdentityProviderWhenItAnswers(t *testing.T) {
	state := t.TempDir()
	now := func() time.Time { return time.Date(2026, 11, 25, 20, 0, 0, 0, time.UTC) }
	var log bytes.Buffer
	healthy := false
	confirm := confirmIdentityProvider(state, now, "lab1", "lab1.example.org",
		func(context.Context) bool { return healthy }, &log)

	err := confirm(context.Background())
	if err == nil || !strings.Contains(err.Error(), "https://keycloak.lab1.example.org/realms/officina") ||
		!strings.Contains(err.Error(), "officina-bootloader") {
		t.Fatalf("error %v, want one naming the realm and the deployer's client", err)
	}
	if _, ok, _ := stages.NewInstallStateStore(state, now).Load(); ok {
		t.Error("an identity provider that does not answer was recorded")
	}

	healthy = true
	if err := confirm(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, ok, err := stages.NewInstallStateStore(state, now).Load()
	if err != nil || !ok || !st.IdentityProviderExists() || st.InstalledAt != nil {
		t.Fatalf("state %+v %v %v: want the identity provider recorded, not the lab installed", st, ok, err)
	}
	if !strings.Contains(log.String(), "device sign-in") || !strings.Contains(log.String(), "officina-admin") {
		t.Errorf("log %q does not tell the operator that the next command signs in with officina-admin", log.String())
	}
}

// The production stage 4 confirms the identity provider.
func TestProductionStage4ConfirmsTheIdentityProvider(t *testing.T) {
	repoLayout(t)
	f := newStage3Fixture(t)
	s := f.sess
	s.d.ansible = stages.Ansible{Playbook: "site.yml", ExtraVarsFile: filepath.Join(t.TempDir(), unsealVarsFile)}
	s.d.fsRoot = t.TempDir()
	s.d.identityHealthy = func(context.Context) bool { return false }
	ss, err := productionStages(s)
	if err != nil {
		t.Fatal(err)
	}
	st4 := ss[3].(*stages.Stage4)
	if st4.IdentityProvider == nil {
		t.Fatal("stage 4 does not confirm the identity provider")
	}
	if err := st4.IdentityProvider(context.Background()); err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("an identity provider that does not answer: %v", err)
	}
}

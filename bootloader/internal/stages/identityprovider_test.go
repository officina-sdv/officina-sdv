// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// The identity provider is recorded once, when stage 4 confirmed it; from
// then on the lab signs its operator in, whether or not a smoke run passed.
func TestIdentityProviderRecordedOnce(t *testing.T) {
	s, c, dir := newStore(t)
	if _, err := s.RecordPlan("lab1", true); err != nil {
		t.Fatal(err)
	}
	st, _, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.IdentityProviderExists() {
		t.Fatal("a fresh lab has an identity provider")
	}
	if err := s.MarkIdentityProvider("lab1"); err != nil {
		t.Fatal(err)
	}
	first := c.t
	c.t = c.t.Add(time.Hour)
	if err := s.MarkIdentityProvider("lab1"); err != nil {
		t.Fatal(err)
	}
	st, _, err = s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.IdentityProviderAt == nil || !st.IdentityProviderAt.Equal(first) {
		t.Errorf("identityProviderAt %v, want %v (set once)", st.IdentityProviderAt, first)
	}
	if !st.IdentityProviderExists() || st.InstalledAt != nil {
		t.Errorf("state %+v: want the identity provider without installedAt", st)
	}
	if m := readState(t, dir); m["identityProviderAt"] == nil {
		t.Errorf("install-state.json %v lacks identityProviderAt", m)
	}
}

// A lab installed before the identity provider was recorded has one.
func TestInstalledLabHasTheIdentityProvider(t *testing.T) {
	_, _, dir := newStore(t)
	writeState(t, dir, `{"labName":"lab1","firstPlanAt":"2026-10-01T08:00:00Z","installedAt":"2026-10-01T14:00:00Z"}`)
	st, ok, err := stages.NewInstallStateStore(dir, nil).Load()
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if !st.IdentityProviderExists() {
		t.Error("an installed lab has no identity provider")
	}
}

// A new install cycle on a fresh lab forgets the identity provider of the
// earlier one.
func TestFreshCycleForgetsTheIdentityProvider(t *testing.T) {
	s, _, dir := newStore(t)
	writeState(t, dir, `{"labName":"lab1","firstPlanAt":"2026-10-01T08:00:00Z","identityProviderAt":"2026-10-01T12:00:00Z"}`)
	st, err := s.RecordPlan("lab1", true)
	if err != nil {
		t.Fatal(err)
	}
	if st.IdentityProviderExists() {
		t.Errorf("state %+v: a fresh lab kept the identity provider", st)
	}
}

// identityStep records when stage 4 confirmed the identity provider,
// relative to the hand-over and the rotation.
type identityStep struct {
	h   *handoverStep
	wf  *fakeWorkflows
	ran int
	// handovers and submissions seen when it ran.
	handovers, submissions int
	err                    error
}

func (i *identityStep) confirm(context.Context) error {
	i.ran++
	i.handovers = i.h.ran
	i.submissions = len(i.wf.submitted)
	return i.err
}

// Stage 4 confirms the identity provider after the hand-over of the first
// administrator's password and before the rotation.
func TestStage4ConfirmsTheIdentityProviderAfterTheHandover(t *testing.T) {
	wf := &fakeWorkflows{phase: "Succeeded", rotated: []string{"sso-harbor"}}
	h := &handoverStep{wf: wf}
	id := &identityStep{h: h, wf: wf}
	s4 := newStage4(healthyCluster())
	s4.Handover = h
	s4.IdentityProvider = id.confirm
	s4.Rotation = &stages.SecretRotation{Workflows: wf, MaxAgeDays: 30}
	if err := s4.Run(context.Background(), &stages.RunContext{Plan: planWithSecrets("sso-harbor")}); err != nil {
		t.Fatal(err)
	}
	if id.ran != 1 || id.handovers != 1 || id.submissions != 0 || len(wf.submitted) != 1 {
		t.Errorf("confirmed %d time(s) after %d hand-over(s) and %d submission(s); want once, after the hand-over, before the rotation",
			id.ran, id.handovers, id.submissions)
	}
}

// An identity provider that cannot be confirmed stops stage 4.
func TestStage4StopsWhenTheIdentityProviderIsNotConfirmed(t *testing.T) {
	wf := &fakeWorkflows{phase: "Succeeded", rotated: []string{"sso-harbor"}}
	h := &handoverStep{wf: wf}
	id := &identityStep{h: h, wf: wf, err: errors.New("no device code")}
	s4 := newStage4(healthyCluster())
	s4.Handover = h
	s4.IdentityProvider = id.confirm
	s4.Rotation = &stages.SecretRotation{Workflows: wf, MaxAgeDays: 30}
	err := s4.Run(context.Background(), &stages.RunContext{Plan: planWithSecrets("sso-harbor")})
	if err == nil {
		t.Fatal("stage 4 passed without the identity provider")
	}
	if len(wf.submitted) != 0 {
		t.Error("the rotation ran without the identity provider")
	}
}

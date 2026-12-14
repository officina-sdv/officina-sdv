// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// handoverStep records when stage 4 ran the first administrator's
// hand-over, relative to the rotation's submissions.
type handoverStep struct {
	wf          *fakeWorkflows
	ran         int
	submissions int
	err         error
}

func (h *handoverStep) Run(context.Context) error {
	h.ran++
	h.submissions = len(h.wf.submitted)
	return h.err
}

// Stage 4 hands the first administrator's one-time password over after the
// health wait and before the secret rotation.
func TestStage4HandsOverBeforeTheRotation(t *testing.T) {
	wf := &fakeWorkflows{phase: "Succeeded", rotated: []string{"sso-harbor"}}
	h := &handoverStep{wf: wf}
	s4 := newStage4(healthyCluster())
	s4.Handover = h
	s4.Rotation = &stages.SecretRotation{Workflows: wf, MaxAgeDays: 30}
	rec := &recorder{}
	if _, err := registry(t, rec.stage(1), rec.stage(2), rec.stage(3), s4, rec.stage(5)).Run(context.Background(), planWithSecrets("sso-harbor")); err != nil {
		t.Fatal(err)
	}
	if h.ran != 1 || h.submissions != 0 || len(wf.submitted) != 1 {
		t.Errorf("hand-over ran %d time(s) with %d submission(s) before it, %d after; want once, before the rotation", h.ran, h.submissions, len(wf.submitted))
	}
}

// A failed hand-over stops stage 4 before the rotation.
func TestStage4HandoverFailureStopsTheStage(t *testing.T) {
	wf := &fakeWorkflows{phase: "Succeeded", rotated: []string{"sso-harbor"}}
	h := &handoverStep{wf: wf, err: errors.New("secret store unreachable")}
	s4 := newStage4(healthyCluster())
	s4.Handover = h
	s4.Rotation = &stages.SecretRotation{Workflows: wf, MaxAgeDays: 30}
	if err := s4.Run(context.Background(), &stages.RunContext{Plan: planWithSecrets("sso-harbor")}); err == nil {
		t.Fatal("stage 4 passed with a failed hand-over")
	}
	if len(wf.submitted) != 0 {
		t.Error("the rotation ran after a failed hand-over")
	}
}

// The hand-over step reads the entry with the deployer's secret store
// client; without one it fails and names the step, never a value.
func TestFirstAdminHandoverNeedsTheSecretStore(t *testing.T) {
	h := &stages.FirstAdminHandover{StateDir: t.TempDir(), RunID: "run1",
		Client: func(context.Context) (stages.HandoverStore, error) { return nil, errors.New("no secret store") }}
	if err := h.Run(context.Background()); err == nil {
		t.Fatal("the hand-over passed without a secret store")
	}
}

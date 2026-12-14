// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// HandoverStore is the secret store client of the deployer, logged in with
// its own Kubernetes auth role, which may read and destroy the first
// administrator's entry.
type HandoverStore = *openbao.Client

// FirstAdminHandover hands the first administrator's one-time password
// over at stage 4: it reads kv/officina/handover/first-admin, appends the
// password to the hand-over file written at stage 3 (or a new one for this
// run when none is left), shows it once and destroys every version of the
// entry. A resumed run appends only a line that is not there yet. Without
// the entry it changes nothing.
type FirstAdminHandover struct {
	// Client returns the deployer's secret store client.
	Client   func(ctx context.Context) (HandoverStore, error)
	StateDir string
	RunID    string
	// Term shows the password once; nil shows nothing.
	Term io.Writer
}

// Run implements the stage-4 hand-over step.
func (h *FirstAdminHandover) Run(ctx context.Context) error {
	if h.Client == nil {
		return errors.New("first administrator hand-over: no secret store client")
	}
	c, err := h.Client(ctx)
	if err != nil {
		return fmt.Errorf("first administrator hand-over: %w", err)
	}
	if c == nil {
		return errors.New("first administrator hand-over: no secret store client")
	}
	if err := openbao.HandOverFirstAdmin(ctx, c, h.StateDir, h.RunID, h.Term); err != nil {
		return fmt.Errorf("first administrator hand-over: %w", err)
	}
	return nil
}

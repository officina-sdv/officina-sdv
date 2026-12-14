// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"errors"
	"io"

	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// OpenBaoResume is the stage-3 entry point to the secret store: it checks
// before it acts, so that a run that follows an interrupted one continues
// from the state it finds. A configured secret store is left as it is; one
// initialised by a run that stopped before its hand-over file is reset and
// initialised again (audited); one whose hand-over was written gets a new
// root token from three recovery shares, read from the hand-over file or
// typed at the terminal, and its configuration is finished. The share sets
// of one initialisation are handed over once.
type OpenBaoResume struct {
	Kube kubernetes.Interface
	// Client returns a client of the first OpenBao pod.
	Client   func(ctx context.Context) (*openbao.Client, error)
	StateDir string
	RunID    string
	CAKeyPEM []byte
	// Terminal shows the hand-over once; Log receives progress messages.
	Terminal io.Writer
	Log      io.Writer
	// Shares reads recovery shares typed at a terminal.
	Shares openbao.ShareReader
	Poller Poller
	// ConformanceEnabled creates the role of the conformance scenarios.
	ConformanceEnabled bool
	// Audit records an audit action of the run.
	Audit func(action string)
	// Fault is called at the secret store's fault points (test labs).
	Fault func(point string)
}

// Run waits for the first OpenBao pod and initialises, resumes or leaves
// the secret store as its state requires.
func (r *OpenBaoResume) Run(ctx context.Context) (openbao.Result, error) {
	if r.Kube == nil || r.Client == nil || r.StateDir == "" || r.RunID == "" {
		return openbao.Result{}, errors.New("openbao resume: cluster, client, state directory and run ID are required")
	}
	if err := WaitPodRunning(ctx, r.Kube, OpenBaoNamespace, "openbao-0", r.Poller); err != nil {
		return openbao.Result{}, err
	}
	client, err := r.Client(ctx)
	if err != nil {
		return openbao.Result{}, err
	}
	setup := &openbao.Setup{
		Client: client, Kube: r.Kube, StateDir: r.StateDir, RunID: r.RunID,
		CAKeyPEM: r.CAKeyPEM, Terminal: r.Terminal, Log: r.Log,
		Shares: r.Shares, ConformanceEnabled: r.ConformanceEnabled, Fault: r.Fault,
		ResetStorage: func(ctx context.Context) error {
			if err := ResetOpenBaoStorage(ctx, r.Kube, r.Poller); err != nil {
				return err
			}
			return WaitPodRunning(ctx, r.Kube, OpenBaoNamespace, "openbao-0", r.Poller)
		},
		Audit: func(_ context.Context, action string) error {
			if r.Audit != nil {
				r.Audit(action)
			}
			return nil
		},
	}
	return setup.Run(ctx)
}

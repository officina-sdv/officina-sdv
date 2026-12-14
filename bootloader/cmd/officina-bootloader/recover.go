// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// recoverPoller bounds the wait for the secret store to unseal.
var recoverPoller = stages.Poller{Timeout: 10 * time.Minute, Interval: 10 * time.Second}

// runRecover is recover-unseal-key: it reads three unseal-key shares at the
// terminal (never from arguments or files), rebuilds the static unseal key,
// places it on the first server and restarts that server's secret store,
// and places it on the other servers only once that one unsealed. The run
// holds the run lock and is audited.
func runRecover(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
	s, err := startSession(ctx, d, g, self, "recover-unseal-key")
	if err != nil {
		return err
	}
	if s.fresh() {
		return &exitError{code: exitEnvironment, name: "cluster-unreachable", msg: "recover-unseal-key: the lab has no cluster"}
	}
	shares := s.d.shares
	if shares == nil {
		shares = terminalShares{in: os.Stdin, out: s.d.stderr}
	}
	addrs := s.addresses()
	nodes := map[string]string{}
	for _, srv := range s.cfg.Servers {
		nodes[srv.Address] = srv.Hostname
	}
	err = s.withLock(ctx, func(ctx context.Context) error {
		r := &stages.RecoverUnsealKey{
			Shares:  shares,
			Servers: addrs,
			WriteKey: func(ctx context.Context, server string, key []byte) error {
				return stages.WriteUnsealKeyOver(ctx, s.d.transport, server, key)
			},
			RestartOpenBao: func(ctx context.Context, server string) error {
				return stages.RestartOpenBaoOn(ctx, s.kube, nodes[server])
			},
			Unsealed: func(ctx context.Context, server string) (bool, error) {
				return stages.OpenBaoUnsealedOn(ctx, s.kube, nodes[server], recoverPoller)
			},
			Log: s.d.stderr,
		}
		return r.Run(ctx)
	})
	if err != nil {
		return asExit(err, "recover-failed")
	}
	_, _ = fmt.Fprintf(s.d.stdout, "recover-unseal-key %s: the unseal key is on %d servers\n", s.runID, len(addrs))
	return nil
}

var _ openbao.ShareReader = terminalShares{}

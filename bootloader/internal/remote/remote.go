// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package remote declares how the deployer runs commands on the lab servers.
// Every server access goes through a Transport, so that tests can record each
// command and refuse any write.
package remote

import "context"

// Result is the outcome of one command on a server.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Transport runs one shell command on a server, identified by its address or
// host name, with optional standard input. A non-zero exit status is reported
// in Result, not as an error; the error is for transport failures (for
// example an unreachable server).
type Transport interface {
	Run(ctx context.Context, host, cmd string, stdin []byte) (Result, error)
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHConfig names the SSH credentials of a lab by path.
type SSHConfig struct {
	User       string
	KeyFile    string // private key file, mode no wider than 0600
	KnownHosts string // pinned host keys of the servers
	Timeout    time.Duration
}

// SSHRunner runs commands on the lab servers over SSH. Host keys are checked
// against the known-hosts file; an unknown or changed key is refused.
type SSHRunner struct {
	cfg    *ssh.ClientConfig
	dialer net.Dialer
}

// NewSSHRunner reads the key and the known-hosts file.
func NewSSHRunner(c SSHConfig) (*SSHRunner, error) {
	key, err := os.ReadFile(c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("ssh key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		// The error never contains key material.
		return nil, fmt.Errorf("ssh key %s: %w", c.KeyFile, err)
	}
	hostKeys, err := knownhosts.New(c.KnownHosts)
	if err != nil {
		return nil, fmt.Errorf("known hosts: %w", err)
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	return &SSHRunner{
		cfg: &ssh.ClientConfig{
			User:            c.User,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: hostKeys,
			Timeout:         timeout,
		},
		dialer: net.Dialer{Timeout: timeout},
	}, nil
}

// Run connects to host (address, with an optional port; default 22), runs the
// command and returns its standard output. A connection that closes before an
// exit status arrives returns ErrConnectionLost.
func (r *SSHRunner) Run(ctx context.Context, host string, argv []string) ([]byte, error) {
	return r.RunInput(ctx, host, argv, nil)
}

// RunInput is Run with data on the command's standard input, for values that
// must not appear on a command line (where the server may log them).
func (r *SSHRunner) RunInput(ctx context.Context, host string, argv []string, stdin []byte) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command")
	}
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, "22")
	}
	conn, err := r.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh %s: %w", host, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, r.cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ssh %s: %w", host, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer func() { _ = client.Close() }()

	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("ssh %s: %w", host, err)
	}
	defer func() { _ = sess.Close() }()
	var stdout, stderr bytes.Buffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	go func() { done <- sess.Run(Quote(argv)) }()
	select {
	case <-ctx.Done():
		_ = client.Close()
		return nil, ctx.Err()
	case err = <-done:
	}
	var missing *ssh.ExitMissingError
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return stdout.Bytes(), nil
	case errors.As(err, &missing):
		return stdout.Bytes(), ErrConnectionLost
	case errors.As(err, &exit):
		// Only the exit status is reported; remote output may hold anything.
		return stdout.Bytes(), fmt.Errorf("ssh %s: %s exited with status %d", host, argv[0], exit.ExitStatus())
	default:
		return stdout.Bytes(), fmt.Errorf("ssh %s: %w", host, err)
	}
}

// Quote joins argv into one POSIX shell command line, quoting every argument.
func Quote(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		if a != "" && strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./=:@") == "" {
			parts[i] = a
			continue
		}
		parts[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(parts, " ")
}

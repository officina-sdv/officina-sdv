// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHConfig configures the SSH transport to the lab servers.
type SSHConfig struct {
	User string
	// KeyFile is the private key (a SecretFileRef path).
	KeyFile string
	// KnownHostsFile pins every server's host key; unknown keys are refused.
	KnownHostsFile string
	Port           int
	DialTimeout    time.Duration
}

// SSH runs commands over SSH, one connection per server, reused for the run.
type SSH struct {
	cfg    *ssh.ClientConfig
	port   int
	mu     sync.Mutex
	conns  map[string]*ssh.Client
	dialer net.Dialer
}

var _ Transport = (*SSH)(nil)

// NewSSH reads the key and the known hosts and returns the transport.
func NewSSH(c SSHConfig) (*SSH, error) {
	key, err := os.ReadFile(c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("SSH key %s cannot be read", c.KeyFile)
	}
	signer, err := ssh.ParsePrivateKey(key)
	clear(key)
	if err != nil {
		return nil, fmt.Errorf("SSH key %s is not an unencrypted private key", c.KeyFile)
	}
	hostKeys, err := knownhosts.New(c.KnownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("known hosts %s: %w", c.KnownHostsFile, err)
	}
	if c.Port == 0 {
		c.Port = 22
	}
	if c.DialTimeout == 0 {
		c.DialTimeout = 15 * time.Second
	}
	return &SSH{
		cfg: &ssh.ClientConfig{
			User:            c.User,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: hostKeys,
			Timeout:         c.DialTimeout,
		},
		port:   c.Port,
		conns:  map[string]*ssh.Client{},
		dialer: net.Dialer{Timeout: c.DialTimeout},
	}, nil
}

func (s *SSH) client(ctx context.Context, host string) (*ssh.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.conns[host]; ok {
		return c, nil
	}
	addr := net.JoinHostPort(host, strconv.Itoa(s.port))
	conn, err := s.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, s.cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	c := ssh.NewClient(cc, chans, reqs)
	s.conns[host] = c
	return c, nil
}

// Run implements Transport.
func (s *SSH) Run(ctx context.Context, host, cmd string, stdin []byte) (Result, error) {
	c, err := s.client(ctx, host)
	if err != nil {
		return Result{}, err
	}
	sess, err := c.NewSession()
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = sess.Close() }()
	var stdout, stderr bytes.Buffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		return Result{}, ctx.Err()
	case err = <-done:
	}
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	var exit *ssh.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.ExitCode = exit.ExitStatus()
	default:
		return res, err
	}
	return res, nil
}

// Close closes every connection.
func (s *SSH) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for h, c := range s.conns {
		errs = append(errs, c.Close())
		delete(s.conns, h)
	}
	return errors.Join(errs...)
}

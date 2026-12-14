// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package remote_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// sshServer is an in-process SSH server that accepts one client key and runs
// "exec" requests: "exit <n>" exits with n, "sleep" blocks until the session
// ends, anything else echoes the command and the standard input.
type sshServer struct {
	addr    string
	hostKey ssh.Signer

	mu       sync.Mutex
	commands []string
	conns    int
}

func newSSHServer(t *testing.T, clientKey ssh.PublicKey) *sshServer {
	t.Helper()
	_, hk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) != string(clientKey.Marshal()) {
			return nil, errors.New("unknown key")
		}
		return nil, nil
	}}
	cfg.AddHostKey(hostKey)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &sshServer{addr: l.Addr().String(), hostKey: hostKey}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	return s
}

func (s *sshServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	s.mu.Lock()
	s.conns++
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, in, err := nc.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, in)
	}
}

func (s *sshServer) session(ch ssh.Channel, in <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range in {
		if req.Type != "exec" {
			_ = req.Reply(req.Type == "signal", nil)
			if req.Type == "signal" {
				return
			}
			continue
		}
		cmd := string(req.Payload[4:])
		s.mu.Lock()
		s.commands = append(s.commands, cmd)
		s.mu.Unlock()
		_ = req.Reply(true, nil)
		status := 0
		switch {
		case strings.HasPrefix(cmd, "exit "):
			status, _ = strconv.Atoi(strings.TrimPrefix(cmd, "exit "))
			_, _ = ch.Stderr().Write([]byte("failed\n"))
		case cmd == "sleep":
			for r := range in {
				if r.Type == "signal" {
					return
				}
			}
			return
		default:
			stdin, _ := io.ReadAll(ch)
			_, _ = ch.Write([]byte("ran: " + cmd + "\n" + string(stdin)))
		}
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(status)) //nolint:gosec // a small exit status
		_, _ = ch.SendRequest("exit-status", false, b)
		return
	}
}

// clientFiles writes the client key and the known hosts that pin the
// server's host key for 127.0.0.1 on its port.
func clientFiles(t *testing.T, s *sshServer, key ed25519.PrivateKey) (keyFile, knownHosts string, port int) {
	t.Helper()
	dir := t.TempDir()
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	keyFile = filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	host, p, _ := net.SplitHostPort(s.addr)
	port, _ = strconv.Atoi(p)
	knownHosts = filepath.Join(dir, "known_hosts")
	line := "[" + host + "]:" + p + " " + string(ssh.MarshalAuthorizedKey(s.hostKey.PublicKey()))
	if err := os.WriteFile(knownHosts, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return keyFile, knownHosts, port
}

func clientKey(t *testing.T) (ed25519.PrivateKey, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return priv, sp
}

func TestSSHRunsCommandsOnOneConnection(t *testing.T) {
	priv, pub := clientKey(t)
	srv := newSSHServer(t, pub)
	keyFile, knownHosts, port := clientFiles(t, srv, priv)
	tr, err := remote.NewSSH(remote.SSHConfig{User: "officina", KeyFile: keyFile, KnownHostsFile: knownHosts, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()
	ctx := context.Background()
	res, err := tr.Run(ctx, "127.0.0.1", "cat /etc/os-release", []byte("stdin data"))
	if err != nil || res.ExitCode != 0 || string(res.Stdout) != "ran: cat /etc/os-release\nstdin data" {
		t.Fatalf("run: %+v %v", res, err)
	}
	res, err = tr.Run(ctx, "127.0.0.1", "exit 3", nil)
	if err != nil || res.ExitCode != 3 || string(res.Stderr) != "failed\n" {
		t.Errorf("exit status: %+v %v", res, err)
	}
	srv.mu.Lock()
	conns := srv.conns
	srv.mu.Unlock()
	if conns != 1 {
		t.Errorf("%d connections; one per server is reused for the run", conns)
	}

	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := tr.Run(cctx, "127.0.0.1", "sleep", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a cancelled command: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

func TestSSHRefusesAnUnpinnedHostKey(t *testing.T) {
	priv, pub := clientKey(t)
	srv := newSSHServer(t, pub)
	keyFile, _, port := clientFiles(t, srv, priv)
	other := newSSHServer(t, pub)
	_, knownHosts, _ := clientFiles(t, other, priv)
	// The known hosts pin another server's key for this address.
	data, _ := os.ReadFile(knownHosts)
	_, otherPort, _ := net.SplitHostPort(other.addr)
	data = []byte(strings.Replace(string(data), "]:"+otherPort+" ", "]:"+strconv.Itoa(port)+" ", 1))
	if err := os.WriteFile(knownHosts, data, 0o600); err != nil {
		t.Fatal(err)
	}
	tr, err := remote.NewSSH(remote.SSHConfig{User: "officina", KeyFile: keyFile, KnownHostsFile: knownHosts, Port: port, DialTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Run(context.Background(), "127.0.0.1", "id", nil); err == nil || !strings.Contains(err.Error(), "key mismatch") {
		t.Errorf("a changed host key: %v", err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.commands) != 0 {
		t.Errorf("commands ran on a server with an unpinned key: %v", srv.commands)
	}
}

func TestNewSSHRefusesBadFiles(t *testing.T) {
	priv, pub := clientKey(t)
	srv := newSSHServer(t, pub)
	keyFile, knownHosts, _ := clientFiles(t, srv, priv)
	dir := t.TempDir()
	if _, err := remote.NewSSH(remote.SSHConfig{KeyFile: filepath.Join(dir, "absent"), KnownHostsFile: knownHosts}); err == nil {
		t.Error("an absent key passed")
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := remote.NewSSH(remote.SSHConfig{KeyFile: bad, KnownHostsFile: knownHosts})
	if err == nil || strings.Contains(err.Error(), "not a key") {
		t.Errorf("an invalid key: %v (the error must not show the file content)", err)
	}
	if _, err := remote.NewSSH(remote.SSHConfig{KeyFile: keyFile, KnownHostsFile: filepath.Join(dir, "absent")}); err == nil {
		t.Error("absent known hosts passed")
	}
	tr, err := remote.NewSSH(remote.SSHConfig{KeyFile: keyFile, KnownHostsFile: knownHosts, Port: 1, DialTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Run(context.Background(), "127.0.0.1", "id", nil); err == nil {
		t.Error("a closed port answered")
	}
}

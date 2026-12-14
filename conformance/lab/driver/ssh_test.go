// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package driver_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// sshServer is an in-process SSH server that records every command and answers
// "find" with a listing, "fail" with status 3 and "reboot" by closing the
// connection without an exit status.
type sshServer struct {
	addr     string
	hostKey  ssh.Signer
	mu       sync.Mutex
	commands []string
}

func startSSHServer(t *testing.T, clientKey ssh.PublicKey) *sshServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if string(k.Marshal()) == string(clientKey.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		},
	}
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
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		for req := range requests {
			if req.Type != "exec" {
				_ = req.Reply(false, nil)
				continue
			}
			n := binary.BigEndian.Uint32(req.Payload[:4])
			cmd := string(req.Payload[4 : 4+n])
			_ = req.Reply(true, nil)
			s.mu.Lock()
			s.commands = append(s.commands, cmd)
			s.mu.Unlock()
			status := uint32(0)
			switch {
			case strings.Contains(cmd, "reboot"):
				_ = ch.Close()
				_ = conn.Close()
				return
			case strings.Contains(cmd, "find"):
				_, _ = ch.Write([]byte("f 600 3 /etc/x\n"))
			case strings.Contains(cmd, "fail"):
				_, _ = ch.Stderr().Write([]byte("secret-looking output\n"))
				status = 3
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{status}))
			_ = ch.Close()
		}
	}
}

func clientFiles(t *testing.T, hostAddr string, hostKey ssh.PublicKey) (keyFile, knownHostsFile string, pub ssh.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyFile = filepath.Join(dir, "id")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	knownHostsFile = filepath.Join(dir, "known_hosts")
	line := ""
	if hostKey != nil {
		line = knownhosts.Line([]string{hostAddr}, hostKey) + "\n"
	}
	if err := os.WriteFile(knownHostsFile, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return keyFile, knownHostsFile, signer.PublicKey()
}

func TestSSHRunner(t *testing.T) {
	// Create the client key first, then the server that trusts it.
	keyFile, _, pub := clientFiles(t, "", nil)
	srv := startSSHServer(t, pub)
	known := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(known, []byte(knownhosts.Line([]string{srv.addr}, srv.hostKey.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := driver.NewSSHRunner(driver.SSHConfig{User: "officina", KeyFile: keyFile, KnownHosts: known})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	out, err := r.Run(ctx, srv.addr, []string{"sudo", "find", "/etc", "-printf", `%y %m %s %p\n`})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "f 600 3 /etc/x\n" {
		t.Errorf("output: %q", out)
	}
	if _, err := r.Run(ctx, srv.addr, []string{"sudo", "date", "--set=6 seconds"}); err != nil {
		t.Fatal(err)
	}
	_, err = r.Run(ctx, srv.addr, []string{"fail"})
	if err == nil || !strings.Contains(err.Error(), "status 3") || strings.Contains(err.Error(), "secret-looking") {
		t.Errorf("failing command: %v", err)
	}
	if _, err := r.Run(ctx, srv.addr, []string{"sudo", "systemctl", "reboot"}); !errors.Is(err, driver.ErrConnectionLost) {
		t.Errorf("reboot: got %v, want ErrConnectionLost", err)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	want := []string{
		`sudo find /etc -printf '%y %m %s %p\n'`,
		`sudo date '--set=6 seconds'`,
		`fail`,
		`sudo systemctl reboot`,
	}
	if strings.Join(srv.commands, "\n") != strings.Join(want, "\n") {
		t.Errorf("recorded commands:\n%q\nwant\n%q", srv.commands, want)
	}
}

func TestSSHRunnerRefusesUnknownHostKey(t *testing.T) {
	keyFile, _, pub := clientFiles(t, "", nil)
	srv := startSSHServer(t, pub)
	_, otherHost, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(otherHost)
	known := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(known, []byte(knownhosts.Line([]string{srv.addr}, otherSigner.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := driver.NewSSHRunner(driver.SSHConfig{User: "officina", KeyFile: keyFile, KnownHosts: known})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(context.Background(), srv.addr, []string{"true"}); err == nil {
		t.Fatal("a changed host key was accepted")
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.commands) != 0 {
		t.Fatalf("command reached a host with an unpinned key: %q", srv.commands)
	}
}

func TestQuote(t *testing.T) {
	got := driver.Quote([]string{"nft", "add", "set", "{", "type", "ipv4_addr", ";", "}", "it's"})
	want := `nft add set '{' type ipv4_addr ';' '}' 'it'\''s'`
	if got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

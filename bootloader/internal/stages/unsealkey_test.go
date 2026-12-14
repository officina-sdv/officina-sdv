// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

func keySum(k []byte) string {
	s := sha256.Sum256(k)
	return hex.EncodeToString(s[:])
}

func keyServers(present bool, sum string) []stages.ServerKey {
	var out []stages.ServerKey
	for _, h := range []string{"s1", "s2", "s3"} {
		out = append(out, stages.ServerKey{Host: h, Present: present, SHA256: sum})
	}
	return out
}

func TestNewUnsealKeySharesBeforePlacement(t *testing.T) {
	state := t.TempDir()
	term := &bytes.Buffer{}
	got, err := stages.PrepareUnsealKey(stages.UnsealKeyInput{StateDir: state, RunID: "run1", Servers: keyServers(false, ""), Terminal: term})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Generated || len(got.Key) != 32 || got.SHA256 != keySum(got.Key) {
		t.Fatalf("result %+v", got)
	}
	// The shares are on disk when the key is handed out for placement.
	path, shares, err := openbao.FindUnsealShares(state)
	if err != nil || path != got.HandoverPath || len(shares) != 5 {
		t.Fatalf("shares %q %d %v", path, len(shares), err)
	}
	var lines []string
	for _, s := range shares {
		lines = append(lines, s.String())
	}
	if k, err := openbao.CombineShares(openbao.UnsealKeySet, lines); err != nil || !bytes.Equal(k, got.Key) {
		t.Errorf("shares do not rebuild the returned key: %v", err)
	}
	if !strings.Contains(term.String(), "unseal-key shares") {
		t.Error("the shares were not shown")
	}

	// A run that failed after generating (key not placed) reuses the shares.
	again, err := stages.PrepareUnsealKey(stages.UnsealKeyInput{StateDir: state, RunID: "run2", Servers: keyServers(false, ""), Terminal: io.Discard})
	if err != nil || again.Generated || !bytes.Equal(again.Key, got.Key) {
		t.Errorf("re-run: generated %v, same key %v, %v", again.Generated, bytes.Equal(again.Key, got.Key), err)
	}
	entries, _ := os.ReadDir(state + "/handover")
	if len(entries) != 1 {
		t.Errorf("%d hand-over files, want 1", len(entries))
	}
}

func TestUnsealKeyFromSharesMatchesTheServers(t *testing.T) {
	state := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := openbao.WriteUnsealShares(state, "run1", key, io.Discard); err != nil {
		t.Fatal(err)
	}
	// Some servers hold the key, one lacks it: the key is placed there.
	ss := keyServers(true, keySum(key))
	ss[2] = stages.ServerKey{Host: "s3"}
	got, err := stages.PrepareUnsealKey(stages.UnsealKeyInput{StateDir: state, RunID: "run2", Servers: ss, Terminal: io.Discard})
	if err != nil || got.Generated || !bytes.Equal(got.Key, key) {
		t.Fatalf("reuse: %+v %v", got, err)
	}
	// A server holding another key is an error naming the recovery command.
	ss[1].SHA256 = strings.Repeat("0", 64)
	_, err = stages.PrepareUnsealKey(stages.UnsealKeyInput{StateDir: state, RunID: "run2", Servers: ss, Terminal: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "recover-unseal-key") || !strings.Contains(err.Error(), "s2") {
		t.Errorf("mismatch: %v", err)
	}
}

func TestUnsealKeyOnServersWithoutShares(t *testing.T) {
	sum := strings.Repeat("a", 64)
	// Handed over earlier: the administrator holds the shares; nothing to place.
	got, err := stages.PrepareUnsealKey(stages.UnsealKeyInput{StateDir: t.TempDir(), RunID: "run9", Servers: keyServers(true, sum), HandedOver: true, Terminal: io.Discard})
	if err != nil || got.Key != nil || got.Generated {
		t.Errorf("handed over: %+v %v", got, err)
	}
	// A server without the key cannot be repaired without the shares.
	ss := keyServers(true, sum)
	ss[0] = stages.ServerKey{Host: "s1"}
	if _, err := stages.PrepareUnsealKey(stages.UnsealKeyInput{StateDir: t.TempDir(), RunID: "run9", Servers: ss, HandedOver: true, Terminal: io.Discard}); err == nil ||
		!strings.Contains(err.Error(), "recover-unseal-key") {
		t.Errorf("missing copy without shares: %v", err)
	}
	// Never handed over: stop, exit 1, pointing to recover-unseal-key.
	state := t.TempDir()
	_, err = stages.PrepareUnsealKey(stages.UnsealKeyInput{StateDir: state, RunID: "run9", Servers: keyServers(true, sum), Terminal: io.Discard})
	if !errors.Is(err, stages.ErrNoUnsealShares) || !strings.Contains(err.Error(), "recover-unseal-key") {
		t.Fatalf("no shares: %v", err)
	}
	var ec interface{ ExitCode() int }
	if !errors.As(err, &ec) || ec.ExitCode() != 1 {
		t.Errorf("exit status of %v", err)
	}
	if entries, _ := os.ReadDir(state + "/handover"); len(entries) != 0 {
		t.Error("a new key was generated although one exists on the servers")
	}
}

// The probe playbook reports presence and SHA-256 per server, never the key.
func TestParseUnsealKeyState(t *testing.T) {
	out := []byte(`{"plays": [{"play": {"name": "Unseal key state"}, "tasks": [
	  {"task": {"name": "Probe the unseal key file"}, "hosts": {
	    "s1": {"stat": {"exists": true, "checksum": "` + strings.Repeat("b", 64) + `"}},
	    "s2": {"stat": {"exists": false}}}}]}], "stats": {}}`)
	got, err := stages.ParseUnsealKeyState(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != (stages.ServerKey{Host: "s1", Present: true, SHA256: strings.Repeat("b", 64)}) || got[1] != (stages.ServerKey{Host: "s2"}) {
		t.Errorf("state %+v", got)
	}
	if _, err := stages.ParseUnsealKeyState([]byte("not json")); err == nil {
		t.Error("invalid output accepted")
	}
	if _, err := stages.ParseUnsealKeyState([]byte(`{"plays": []}`)); err == nil {
		t.Error("output without the probe accepted")
	}
}

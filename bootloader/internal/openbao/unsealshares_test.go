// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

func newKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

// The unseal-key shares are written at generation, before the key reaches
// any server: the file holds only that set, rebuilds the key, and the
// terminal shows each share once.
func TestWriteUnsealShares(t *testing.T) {
	state := t.TempDir()
	key := newKey(t)
	term := &bytes.Buffer{}
	path, err := openbao.WriteUnsealShares(state, "run1", key, term)
	if err != nil {
		t.Fatal(err)
	}
	if path != openbao.HandoverPath(state, "run1") {
		t.Errorf("path %q", path)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("hand-over file: %v %v", st, err)
	}
	data, _ := os.ReadFile(path)
	unseal := sharesIn(section(string(data), "unseal-key shares"))
	if len(unseal) != 5 {
		t.Fatalf("%d unseal-key shares in the file", len(unseal))
	}
	if rec := sharesIn(section(string(data), "recovery shares")); len(rec) != 0 {
		t.Errorf("recovery shares before init: %v", rec)
	}
	var lines []string
	for _, s := range unseal {
		lines = append(lines, s.String())
		if n := strings.Count(term.String(), s.Value); n != 1 {
			t.Errorf("share shown %d times", n)
		}
	}
	got, err := openbao.CombineShares(openbao.UnsealKeySet, lines[1:4])
	if err != nil || !bytes.Equal(got, key) {
		t.Errorf("shares do not rebuild the key: %v", err)
	}
	if bytes.Contains(data, key) || strings.Contains(term.String(), string(key)) {
		t.Error("the key itself was written")
	}
	// Never overwritten.
	if _, err := openbao.WriteUnsealShares(state, "run1", newKey(t), io.Discard); err == nil {
		t.Error("an existing hand-over file was overwritten")
	}
}

func TestFindUnsealShares(t *testing.T) {
	state := t.TempDir()
	if p, s, err := openbao.FindUnsealShares(state); p != "" || s != nil || err != nil {
		t.Errorf("empty state: %q %v %v", p, s, err)
	}
	// A file that holds only the first administrator's password does not count.
	other := openbao.HandoverPath(state, "run0")
	if err := os.MkdirAll(filepath.Dir(other), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("First administrator one-time password: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	path, err := openbao.WriteUnsealShares(state, "run1", key, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	p, shares, err := openbao.FindUnsealShares(state)
	if err != nil || p != path || len(shares) != 5 {
		t.Fatalf("found %q, %d shares, %v", p, len(shares), err)
	}
	var lines []string
	for _, s := range shares {
		lines = append(lines, s.String())
	}
	if got, err := openbao.CombineShares(openbao.UnsealKeySet, lines); err != nil || !bytes.Equal(got, key) {
		t.Errorf("found shares do not rebuild the key: %v", err)
	}
}

// The recovery shares are appended to the file of the unseal-key shares,
// even when stage 3 runs in a later run than stage 1.
func TestRecoverySharesJoinTheUnsealFile(t *testing.T) {
	e := newSetupEnv(t)
	path, err := openbao.WriteUnsealShares(e.state, "run1", e.key, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	e.prepared = true
	res := runSetup(t, e, "run2")
	if res.HandoverPath != path {
		t.Errorf("recovery shares went to %q, want %q", res.HandoverPath, path)
	}
	entries, _ := os.ReadDir(filepath.Join(e.state, "handover"))
	if len(entries) != 1 {
		t.Errorf("%d hand-over files, want 1", len(entries))
	}
	data, _ := os.ReadFile(path)
	if len(sharesIn(section(string(data), "unseal-key shares"))) != 5 || len(sharesIn(section(string(data), "recovery shares"))) != 5 {
		t.Errorf("file does not hold both sets:\n%s", data)
	}
}

// When the administrator already removed the file of the unseal-key
// shares, the recovery shares go to a new file of this run.
func TestRecoverySharesWithoutUnsealFile(t *testing.T) {
	e := newSetupEnv(t)
	e.prepared = true
	res, err := e.setup("run3").Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.HandoverPath != openbao.HandoverPath(e.state, "run3") {
		t.Errorf("recovery shares went to %q", res.HandoverPath)
	}
	data, _ := os.ReadFile(res.HandoverPath)
	if len(sharesIn(section(string(data), "recovery shares"))) != 5 {
		t.Errorf("new file lacks the recovery shares:\n%s", data)
	}
}

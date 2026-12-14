// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// typedShares answers the terminal prompts and records the sets asked for.
type typedShares struct {
	lines []string
	asked []openbao.ShareSet
	n     []int
}

func (t *typedShares) ReadShares(_ context.Context, set openbao.ShareSet, n int) ([]string, error) {
	t.asked, t.n = append(t.asked, set), append(t.n, n)
	return t.lines, nil
}

// recoverWorld is three servers whose OpenBao unseals only with the key.
type recoverWorld struct {
	key     []byte
	events  []string
	written map[string][]byte
	audits  []string
	log     bytes.Buffer
}

func newRecoverWorld(t *testing.T) (*recoverWorld, []openbao.Share) {
	t.Helper()
	w := &recoverWorld{key: make([]byte, 32), written: map[string][]byte{}}
	if _, err := rand.Read(w.key); err != nil {
		t.Fatal(err)
	}
	shares, err := openbao.SplitUnsealKey(w.key)
	if err != nil {
		t.Fatal(err)
	}
	return w, shares
}

func (w *recoverWorld) recovery(shares *typedShares) *stages.RecoverUnsealKey {
	return &stages.RecoverUnsealKey{
		Shares:  shares,
		Servers: []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"},
		WriteKey: func(_ context.Context, server string, key []byte) error {
			w.events = append(w.events, "write:"+server)
			w.written[server] = slices.Clone(key)
			return nil
		},
		RestartOpenBao: func(_ context.Context, server string) error {
			w.events = append(w.events, "restart:"+server)
			return nil
		},
		Unsealed: func(_ context.Context, server string) (bool, error) {
			w.events = append(w.events, "check:"+server)
			return bytes.Equal(w.written[server], w.key), nil
		},
		Audit: func(_ context.Context, result string) error {
			w.audits = append(w.audits, result)
			return nil
		},
		Log: &w.log,
	}
}

func lines(shares []openbao.Share, idx ...int) []string {
	var out []string
	for _, i := range idx {
		out = append(out, shares[i].String())
	}
	return out
}

func TestRecoverUnsealKey(t *testing.T) {
	w, shares := newRecoverWorld(t)
	typed := &typedShares{lines: lines(shares, 0, 2, 4)}
	if err := w.recovery(typed).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(typed.asked, []openbao.ShareSet{openbao.UnsealKeySet}) || !slices.Equal(typed.n, []int{3}) {
		t.Errorf("prompts %v %v, want three unseal-key shares", typed.asked, typed.n)
	}
	want := []string{"write:192.0.2.11", "restart:192.0.2.11", "check:192.0.2.11", "write:192.0.2.12", "write:192.0.2.13"}
	if !slices.Equal(w.events, want) {
		t.Errorf("steps %v, want %v", w.events, want)
	}
	for _, s := range []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		if !bytes.Equal(w.written[s], w.key) {
			t.Errorf("%s holds another key", s)
		}
	}
	if !slices.Equal(w.audits, []string{"success"}) {
		t.Errorf("audit results %v", w.audits)
	}
	for _, s := range shares {
		if strings.Contains(w.log.String(), s.Value) {
			t.Error("the log holds share material")
		}
	}
	if strings.Contains(w.log.String(), fmt.Sprintf("%x", w.key)) {
		t.Error("the log holds the key")
	}
}

// A recovery share is refused, naming its set, before any server is touched.
func TestRecoverRefusesARecoveryShare(t *testing.T) {
	w, shares := newRecoverWorld(t)
	typed := &typedShares{lines: append(lines(shares, 0, 1), openbao.NewShare(openbao.RecoverySet, 3, shares[2].Value).String())}
	err := w.recovery(typed).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "recovery") {
		t.Fatalf("error %v, want a refusal naming the recovery set", err)
	}
	if len(w.events) != 0 {
		t.Errorf("servers touched: %v", w.events)
	}
	if !slices.Equal(w.audits, []string{"failure"}) {
		t.Errorf("audit results %v", w.audits)
	}
}

// A key that does not unseal the first server is never written to the others.
func TestRecoverStopsWhenTheFirstServerStaysSealed(t *testing.T) {
	w, shares := newRecoverWorld(t)
	other := make([]byte, 32)
	if _, err := rand.Read(other); err != nil {
		t.Fatal(err)
	}
	wrong, err := openbao.SplitUnsealKey(other)
	if err != nil {
		t.Fatal(err)
	}
	_ = shares
	err = w.recovery(&typedShares{lines: lines(wrong, 0, 1, 2)}).Run(context.Background())
	if err == nil {
		t.Fatal("a key that does not unseal was accepted")
	}
	if slices.Contains(w.events, "write:192.0.2.12") || slices.Contains(w.events, "write:192.0.2.13") {
		t.Errorf("the key reached the other servers: %v", w.events)
	}
	var ex interface{ ExitCode() int }
	if !errors.As(err, &ex) || ex.ExitCode() != 1 {
		t.Errorf("error %v, want exit 1", err)
	}
}

func TestRecoverNeedsThreeShares(t *testing.T) {
	w, shares := newRecoverWorld(t)
	if err := w.recovery(&typedShares{lines: lines(shares, 0, 1)}).Run(context.Background()); err == nil || len(w.events) != 0 {
		t.Errorf("two shares: %v, steps %v", err, w.events)
	}
}

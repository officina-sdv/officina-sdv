// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// OpenBao answers init with a static seal like Vault: keys and keys_base64
// (empty), recovery_keys (hex), recovery_keys_base64 and root_token. The
// setup reads the base64 recovery keys; with another field name it found
// none, refused the response and lost the root token and the recovery
// shares of an OpenBao that was already initialised.
func TestInitReadsOpenBaosRecoveryKeys(t *testing.T) {
	e := newSetupEnv(t)
	runSetup(t, e, "run1")
	files, err := filepath.Glob(filepath.Join(e.state, "handover", "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("hand-over files %v %v, want one", files, err)
	}
	data, err := os.ReadFile(files[0]) //nolint:gosec // the test's state directory
	if err != nil {
		t.Fatal(err)
	}
	if len(e.bao.recoveryKeys) != 5 {
		t.Fatalf("the fake returned %d recovery keys", len(e.bao.recoveryKeys))
	}
	for i, k := range e.bao.recoveryKeys {
		if !strings.Contains(string(data), k) {
			t.Errorf("recovery share %d (%s) is not in the hand-over file", i+1, k)
		}
	}
}

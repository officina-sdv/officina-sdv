// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"slices"
	"testing"
)

// The secret rotation workflow runs as the service account
// officina-secret-rotation and logs in with the same role and policy as
// officina-handshake.
func TestRotationWorkflowSharesTheHandshakeRole(t *testing.T) {
	e := newSetupEnv(t)
	runSetupWith(t, e, "run1", false)
	r := e.bao.roles["officina-handshake"]
	if r == nil {
		t.Fatal("role officina-handshake missing")
	}
	if got := strList(r["bound_service_account_names"]); !slices.Equal(got, []string{"officina-handshake", "officina-secret-rotation"}) {
		t.Errorf("role officina-handshake service accounts %v, want [officina-handshake officina-secret-rotation]", got)
	}
	if got := strList(r["bound_service_account_namespaces"]); !slices.Equal(got, []string{"officina-handshake"}) {
		t.Errorf("role officina-handshake namespaces %v", got)
	}
	if got := strList(r["token_policies"]); !slices.Equal(got, []string{"officina-handshake"}) {
		t.Errorf("role officina-handshake policies %v", got)
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harbor_test

import (
	"slices"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// The registry never returns the OIDC client secret: the job records the
// fingerprint of the secret it set next to the secret and sets it again
// only when the secret changed.
func TestHiddenClientSecretSetOncePerValue(t *testing.T) {
	e := newEnv()
	e.h.hideSecret = true
	e.run(t)
	calls := len(e.h.calls)
	if res := e.run(t); res.Changes != 0 {
		t.Errorf("second run with a hidden secret changes %d (%v), want 0", res.Changes, res.Changed)
	}
	if slices.Contains(e.h.calls[calls:], "SetOIDCConfig") {
		t.Error("second run set the OIDC settings again")
	}
	e.store.entries["kv/officina/sso/harbor"] = storage.Secret{Data: map[string]string{"clientSecret": "renewed-secret"},
		Metadata: map[string]string{"rotatedAt": now.Format(time.RFC3339)}}
	if res := e.run(t); res.Changes != 1 || e.h.oidc.ClientSecret != "renewed-secret" {
		t.Errorf("renewed secret: changes %d, registry holds it %v", res.Changes, e.h.oidc.ClientSecret == "renewed-secret")
	}
	m := e.store.entries["kv/officina/sso/harbor"].Metadata[harbor.AppliedMetadataKey]
	if m == "" || m == "renewed-secret" {
		t.Errorf("marker %q, want a fingerprint", m)
	}
}

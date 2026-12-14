// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/openbao"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// The secret store's auth configuration never returns the OIDC client
// secret: the job records its fingerprint next to the secret and sets the
// configuration again only when the secret changed.
func TestHiddenClientSecretSetOncePerValue(t *testing.T) {
	b := newBao()
	b.hideSecret = true
	run(t, b)
	writes := b.writes
	if res := run(t, b); res.Changes != 0 || b.writes != writes {
		t.Errorf("second run with a hidden secret: changes %d, writes %d", res.Changes, b.writes-writes)
	}
	b.store["kv/officina/sso/openbao"] = storage.Secret{Data: map[string]string{"clientSecret": "renewed-secret"}}
	if res := run(t, b); res.Changes != 1 || b.oidc.ClientSecret != "renewed-secret" {
		t.Errorf("renewed secret: changes %d, set %v", res.Changes, b.oidc.ClientSecret == "renewed-secret")
	}
	if m := b.store["kv/officina/sso/openbao"].Metadata[openbao.AppliedMetadataKey]; m == "" || m == "renewed-secret" {
		t.Errorf("marker %q, want a fingerprint", m)
	}
}

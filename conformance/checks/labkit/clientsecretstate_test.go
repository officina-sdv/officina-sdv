// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// The conformance client reads when a client's previous secret stops being
// valid from the client's attributes (view on clients): never a secret, and
// no request to the secret endpoints.
func TestRotatedSecretExpiryFromTheClientAttributes(t *testing.T) {
	l := newCredsLab(t, keycloakSecret())
	exp := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	l.kc.clients = map[string]map[string]any{
		"harbor":  {"client.secret.rotated.expiration.time": "1795687200", "client.secret.rotated": "old-secret-value"},
		"openbao": {"client.secret.creation.time": "1795600800"},
	}
	ctx := context.Background()
	a, err := labkit.NewSmokeAdmin(ctx, l.env, l.k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.RotatedSecretExpiry(ctx, "harbor")
	if err != nil || !got.Equal(exp) {
		t.Errorf("harbor: %v %v, want %v", got, err, exp)
	}
	if got, err := a.RotatedSecretExpiry(ctx, "openbao"); err != nil || !got.IsZero() {
		t.Errorf("openbao without a rotated secret: %v %v, want zero", got, err)
	}
	if _, err := a.RotatedSecretExpiry(ctx, "absent"); err == nil || !strings.Contains(err.Error(), "absent") {
		t.Errorf("unknown client: %v", err)
	}
	for _, req := range l.kc.requests {
		if strings.Contains(req, "client-secret") {
			t.Errorf("secret endpoint requested: %s", req)
		}
	}
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"encoding/json"
	"strings"
	"testing"
)

// The object store matches an identity-provider token's client against the
// provider's client IDs: the record keeps the token's azp and client_id next
// to its audiences, so that a refusal can be read against the registration.
func TestTokenClaimsKeepTheClient(t *testing.T) {
	tok := unsignedJWT(t, map[string]any{"alg": "RS256", "kid": "k"}, map[string]any{
		"iss": "https://keycloak.lab1.example.org/realms/officina", "sub": "u-1", "aud": "account",
		"azp": "officina-conformance", "client_id": "officina-conformance", "iat": 1, "exp": 301,
		"groups": []string{"officina-auditor"}, "email": "someone@example.org",
	})
	c, err := TokenClaimsOf(tok)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"azp":"officina-conformance"`, `"client_id":"officina-conformance"`, `"aud":["account"]`} {
		if !strings.Contains(s, want) {
			t.Errorf("claims %s lack %s", s, want)
		}
	}
	// Only the claims the check names are kept.
	if strings.Contains(s, "someone@example.org") || strings.Contains(s, "groups") {
		t.Errorf("claims %s keep more than the check names", s)
	}
}

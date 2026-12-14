// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package keycloak_test

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/keycloak"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// accessTokenClaims returns the audiences and the client_id values that the
// default scopes of a client add to its access tokens.
func accessTokenClaims(r *kcRealm, clientID string) (aud, clientIDs []string) {
	c := r.clientByID(clientID)
	if c == nil {
		return nil, nil
	}
	for _, id := range c.defaults {
		for _, s := range r.scopes {
			if s["id"] != id {
				continue
			}
			ms, _ := s["protocolMappers"].([]any)
			for _, m := range ms {
				mo, _ := m.(obj)
				cfg, _ := mo["config"].(obj)
				if cfg["access.token.claim"] != "true" {
					continue
				}
				switch mo["protocolMapper"] {
				case "oidc-audience-mapper":
					if v, _ := cfg["included.custom.audience"].(string); v != "" {
						aud = append(aud, v)
					}
					if v, _ := cfg["included.client.audience"].(string); v != "" {
						aud = append(aud, v)
					}
				case "oidc-hardcoded-claim-mapper":
					if cfg["claim.name"] == "client_id" {
						v, _ := cfg["claim.value"].(string)
						clientIDs = append(clientIDs, v)
					}
				}
			}
		}
	}
	return aud, clientIDs
}

// The S3 store's STS accepts an identity-provider token only when its
// audience or its client_id claim is one of the client IDs registered for
// the realm. Keycloak's access tokens carry the audience "account" by
// default, so the access tokens of the deployer's client and, on a test lab,
// of the conformance runner's client name their own client in both claims.
// Neither names the other one, and no other client's tokens name either, so
// tokens of the tools' clients stay refused by the S3 store. A second run
// changes nothing.
func TestSTSClientsNameThemselvesInTheirAccessTokens(t *testing.T) {
	f := newFullKC()
	srv := httptest.NewServer(f)
	defer srv.Close()
	conn := keycloak.Connector{BaseURL: srv.URL, HTTP: srv.Client()}
	store := &memStore{m: map[string]storage.Secret{}}
	cfg := sso.Config{Zone: "lab1.example.org", AdminEmail: "admin@example.org", AdminName: "Lab Administrator",
		TempAdminUser: "temp-admin", TempAdminPassword: "pw", Conformance: true, Secrets: memSecrets{},
		Now: func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) }}
	ctx := context.Background()
	if _, err := sso.Run(ctx, cfg, conn, store); err != nil {
		t.Fatalf("first run: %v", err)
	}
	o := f.realms[sso.RealmName]
	sts := []string{"officina-bootloader", sso.ConformanceClient}
	for _, id := range sts {
		aud, ids := accessTokenClaims(o, id)
		if !slices.Contains(aud, id) {
			t.Errorf("access tokens of %s have the audiences %v, want %s among them", id, aud, id)
		}
		if !slices.Equal(ids, []string{id}) {
			t.Errorf("access tokens of %s have client_id %v, want exactly [%s]", id, ids, id)
		}
		for _, other := range sts {
			if other != id && slices.Contains(aud, other) {
				t.Errorf("access tokens of %s name the other client %s in their audience", id, other)
			}
		}
	}
	if aud, _ := accessTokenClaims(o, "officina-bootloader"); !slices.Contains(aud, "kubernetes") {
		t.Errorf("access tokens of officina-bootloader lost the Kubernetes audience: %v", aud)
	}
	for _, id := range []string{"argocd", "argo-workflows", "harbor", "openbao"} {
		aud, ids := accessTokenClaims(o, id)
		for _, c := range sts {
			if slices.Contains(aud, c) || slices.Contains(ids, c) {
				t.Errorf("access tokens of %s name %s (audiences %v, client_id %v)", id, c, aud, ids)
			}
		}
	}
	second, err := sso.Run(ctx, cfg, conn, store)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if second.Changes != 0 {
		t.Errorf("second run changes %d: %v", second.Changes, second.Changed)
	}
}

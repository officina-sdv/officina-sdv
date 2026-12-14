// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package rgw_test

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rgw"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// identityAPI is an in-memory store of OIDC providers and STS roles.
type identityAPI struct {
	providers []storage.OIDCProvider
	roles     map[string]storage.Role
	writes    int
	deleted   []string
}

func (a *identityAPI) ListOIDCProviders(context.Context) ([]storage.OIDCProvider, error) {
	return slices.Clone(a.providers), nil
}

func (a *identityAPI) CreateOIDCProvider(_ context.Context, p storage.OIDCProvider) error {
	a.writes++
	for _, q := range a.providers {
		if q.URL == p.URL {
			return errors.New("EntityAlreadyExists")
		}
	}
	p.ARN = "arn:aws:iam:::oidc-provider/" + strings.TrimPrefix(p.URL, "https://")
	a.providers = append(a.providers, p)
	return nil
}

func (a *identityAPI) DeleteOIDCProvider(_ context.Context, arn string) error {
	a.writes++
	a.deleted = append(a.deleted, arn)
	a.providers = slices.DeleteFunc(a.providers, func(p storage.OIDCProvider) bool { return p.ARN == arn })
	return nil
}

func (a *identityAPI) GetRole(_ context.Context, name string) (*storage.Role, error) {
	r, ok := a.roles[name]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

func (a *identityAPI) CreateRole(_ context.Context, r storage.Role) error {
	a.writes++
	a.roles[r.Name] = r
	return nil
}

func (a *identityAPI) UpdateRole(_ context.Context, r storage.Role) error {
	a.writes++
	a.roles[r.Name] = r
	return nil
}

const keycloakZone = "lab1.example.org"

var keycloakThumbprint = strings.Repeat("ab", 20)

func registerKeycloak(t *testing.T, api *identityAPI) int {
	t.Helper()
	n, err := rgw.RegisterKeycloak(context.Background(), rgw.KeycloakConfig{Zone: keycloakZone, Thumbprints: []string{keycloakThumbprint}}, api)
	if err != nil {
		t.Fatalf("register Keycloak: %v", err)
	}
	return n
}

// Realm officina is an OIDC provider of the S3 store, and auditor-read
// trusts its tokens for auditors and administrators only.
func TestKeycloakProviderAndAuditorRole(t *testing.T) {
	api := &identityAPI{roles: map[string]storage.Role{}}
	if n := registerKeycloak(t, api); n != 2 {
		t.Errorf("changes %d, want 2 (provider and role)", n)
	}
	issuer := "https://keycloak." + keycloakZone + "/realms/officina"
	if len(api.providers) != 1 {
		t.Fatalf("providers %+v", api.providers)
	}
	p := api.providers[0]
	if p.URL != issuer || !slices.Contains(p.ClientIDs, "officina-bootloader") || !slices.Equal(p.Thumbprints, []string{keycloakThumbprint}) {
		t.Errorf("provider %+v", p)
	}
	r, ok := api.roles["auditor-read"]
	if !ok {
		t.Fatal("role auditor-read missing")
	}
	if r.MaxSessionDuration != 3600 {
		t.Errorf("maximum session %d s, want 3600", r.MaxSessionDuration)
	}
	if len(r.Trust.Statement) != 1 {
		t.Fatalf("trust %+v", r.Trust)
	}
	st := r.Trust.Statement[0]
	provider := "arn:aws:iam:::oidc-provider/keycloak." + keycloakZone + "/realms/officina"
	if st.Effect != "Allow" || !slices.Equal(st.Principal["Federated"], []string{provider}) ||
		!slices.Equal(st.Action, []string{"sts:AssumeRoleWithWebIdentity"}) {
		t.Errorf("trust statement %+v", st)
	}
	var groups []string
	for _, cond := range st.Condition {
		for k, v := range cond {
			if strings.HasSuffix(k, ":groups") {
				groups = append(groups, v...)
			}
		}
	}
	sort.Strings(groups)
	if !slices.Equal(groups, []string{"officina-admin", "officina-auditor"}) {
		t.Errorf("trusted groups %v, want officina-admin and officina-auditor", groups)
	}
	var actions, resources []string
	for _, s := range r.Policy.Statement {
		if s.Effect != "Allow" {
			t.Errorf("policy statement %+v", s)
		}
		actions = append(actions, s.Action...)
		resources = append(resources, s.Resource...)
	}
	for _, a := range actions {
		if !strings.HasPrefix(a, "s3:Get") && !strings.HasPrefix(a, "s3:List") {
			t.Errorf("auditor-read allows %s, want read and list only", a)
		}
	}
	for _, want := range []string{"s3:GetObject", "s3:ListBucket"} {
		if !slices.Contains(actions, want) {
			t.Errorf("auditor-read lacks %s", want)
		}
	}
	for _, b := range []string{storage.EvidenceBucket, storage.AuditBucket} {
		if !slices.Contains(resources, "arn:aws:s3:::"+b) || !slices.Contains(resources, "arn:aws:s3:::"+b+"/*") {
			t.Errorf("auditor-read does not cover %s: %v", b, resources)
		}
	}
	for _, res := range resources {
		if !strings.Contains(res, storage.EvidenceBucket) && !strings.Contains(res, storage.AuditBucket) {
			t.Errorf("auditor-read covers %s", res)
		}
	}
}

func TestKeycloakRegistrationIsIdempotent(t *testing.T) {
	api := &identityAPI{roles: map[string]storage.Role{}}
	registerKeycloak(t, api)
	writes := api.writes
	if n := registerKeycloak(t, api); n != 0 || api.writes != writes {
		t.Errorf("second run: changes %d, writes %d", n, api.writes-writes)
	}
	// A drifted role is put back.
	r := api.roles["auditor-read"]
	r.MaxSessionDuration = 43200
	api.roles["auditor-read"] = r
	if n := registerKeycloak(t, api); n != 1 || api.roles["auditor-read"].MaxSessionDuration != 3600 {
		t.Errorf("drifted role: changes %d, maximum session %d", n, api.roles["auditor-read"].MaxSessionDuration)
	}
}

func register(t *testing.T, api *identityAPI, cfg rgw.KeycloakConfig) int {
	t.Helper()
	n, err := rgw.RegisterKeycloak(context.Background(), cfg, api)
	if err != nil {
		t.Fatalf("register Keycloak: %v", err)
	}
	return n
}

// On a test lab the provider also trusts tokens of the conformance runner's
// client; elsewhere only the deployer's.
func TestConformanceClientTrustedOnTestLabsOnly(t *testing.T) {
	for _, conformance := range []bool{false, true} {
		api := &identityAPI{roles: map[string]storage.Role{}}
		register(t, api, rgw.KeycloakConfig{Zone: keycloakZone, Thumbprints: []string{keycloakThumbprint}, Conformance: conformance})
		want := []string{"officina-bootloader"}
		if conformance {
			want = append(want, "officina-conformance")
		}
		if len(api.providers) != 1 || !slices.Equal(api.providers[0].ClientIDs, want) {
			t.Errorf("conformance %t: providers %+v, want client IDs %v", conformance, api.providers, want)
		}
	}
}

// A registered provider whose client IDs or thumbprints differ is replaced:
// deleted and created again with the desired ones. One that matches is left
// as it is.
func TestDifferingProviderIsReplaced(t *testing.T) {
	api := &identityAPI{roles: map[string]storage.Role{}}
	base := rgw.KeycloakConfig{Zone: keycloakZone, Thumbprints: []string{keycloakThumbprint}}
	register(t, api, base)
	arn := api.providers[0].ARN

	test := base
	test.Conformance = true
	if n := register(t, api, test); n != 1 {
		t.Errorf("changes %d, want 1 (the provider)", n)
	}
	if !slices.Equal(api.deleted, []string{arn}) || len(api.providers) != 1 ||
		!slices.Equal(api.providers[0].ClientIDs, []string{"officina-bootloader", "officina-conformance"}) {
		t.Errorf("deleted %v, providers %+v", api.deleted, api.providers)
	}
	writes := api.writes
	if n := register(t, api, test); n != 0 || api.writes != writes {
		t.Errorf("unchanged provider: changes %d, writes %d", n, api.writes-writes)
	}
	// The same client IDs in another order are the same provider.
	api.providers[0].ClientIDs = []string{"officina-conformance", "officina-bootloader"}
	if n := register(t, api, test); n != 0 {
		t.Errorf("reordered client IDs: changes %d", n)
	}

	// A changed lab CA changes the thumbprints.
	ca := test
	ca.Thumbprints = []string{strings.Repeat("cd", 20)}
	if n := register(t, api, ca); n != 1 || !slices.Equal(api.providers[0].Thumbprints, ca.Thumbprints) {
		t.Errorf("changed thumbprints: changes %d, providers %+v", n, api.providers)
	}
}

// Through the gateway's IAM API: the provider of a lab registered without the
// conformance client is replaced by one with it.
func TestProviderReplacedThroughTheIAMAPI(t *testing.T) {
	c, f := newClient(t)
	ctx := context.Background()
	cfg := rgw.KeycloakConfig{Zone: keycloakZone, Thumbprints: []string{keycloakThumbprint}}
	if _, err := rgw.RegisterKeycloak(ctx, cfg, c); err != nil {
		t.Fatal(err)
	}
	cfg.Conformance = true
	f.Mutations = nil
	if _, err := rgw.RegisterKeycloak(ctx, cfg, c); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Mutations, []string{"DeleteOpenIDConnectProvider", "CreateOpenIDConnectProvider"}) {
		t.Errorf("mutations %v", f.Mutations)
	}
	p, ok := f.Providers["arn:aws:iam:::oidc-provider/keycloak."+keycloakZone+"/realms/officina"]
	if !ok || len(f.Providers) != 1 || !slices.Equal(p[1], []string{"officina-bootloader", "officina-conformance"}) {
		t.Errorf("providers %v", f.Providers)
	}
}

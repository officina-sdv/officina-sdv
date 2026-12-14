// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package rgw

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// AuditorRole is the STS role through which auditors and administrators
// read the evidence and audit buckets with their identity-provider token.
const AuditorRole = "auditor-read"

// auditorClient is the client whose access tokens auditors use with the
// S3 store's STS (officina-bootloader login --print-token).
const auditorClient = "officina-bootloader"

// conformanceClient is the conformance runner's client: on a test lab the
// smoke check of the STS roles signs the stable smoke users in with it.
const conformanceClient = "officina-conformance"

// KeycloakConfig is the input of the identity-provider registration.
type KeycloakConfig struct {
	// Zone is the lab's DNS zone; the issuer is keycloak.<zone>/realms/officina.
	Zone string
	// Thumbprints are the SHA-1 fingerprints of the CA certificates of the
	// issuer's TLS endpoint.
	Thumbprints []string
	// Conformance marks a test lab: the provider also trusts tokens of the
	// conformance runner's client.
	Conformance bool
}

// clientIDs are the clients whose tokens the provider registration trusts.
func (c KeycloakConfig) clientIDs() []string {
	if c.Conformance {
		return []string{auditorClient, conformanceClient}
	}
	return []string{auditorClient}
}

// IdentityAPI is the part of the S3 store's IAM API the registration uses.
type IdentityAPI interface {
	ListOIDCProviders(ctx context.Context) ([]storage.OIDCProvider, error)
	CreateOIDCProvider(ctx context.Context, p storage.OIDCProvider) error
	DeleteOIDCProvider(ctx context.Context, arn string) error
	GetRole(ctx context.Context, name string) (*storage.Role, error)
	CreateRole(ctx context.Context, r storage.Role) error
	UpdateRole(ctx context.Context, r storage.Role) error
}

func (c KeycloakConfig) host() string { return "keycloak." + c.Zone + "/realms/officina" }

// auditorRole is the desired auditor-read role: tokens of realm officina
// whose groups claim holds officina-auditor or officina-admin may read and
// list the two write-once buckets for at most an hour.
func (c KeycloakConfig) auditorRole() storage.Role {
	host := c.host()
	read := []string{"s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"}
	list := []string{"s3:ListBucket", "s3:ListBucketVersions"}
	var st []storage.Statement
	for _, b := range []string{storage.EvidenceBucket, storage.AuditBucket} {
		st = append(st,
			storage.Statement{Effect: "Allow", Action: read, Resource: []string{"arn:aws:s3:::" + b + "/*"}},
			storage.Statement{Effect: "Allow", Action: list, Resource: []string{"arn:aws:s3:::" + b}})
	}
	return storage.Role{
		Name: AuditorRole,
		Trust: storage.PolicyDocument{Version: "2012-10-17", Statement: []storage.Statement{{
			Effect:    "Allow",
			Principal: map[string][]string{"Federated": {"arn:aws:iam:::oidc-provider/" + host}},
			Action:    []string{"sts:AssumeRoleWithWebIdentity"},
			Condition: map[string]map[string][]string{
				"ForAnyValue:StringEquals": {host + ":groups": {"officina-admin", "officina-auditor"}},
			},
		}}},
		Policy:             storage.PolicyDocument{Version: "2012-10-17", Statement: st},
		MaxSessionDuration: 3600,
	}
}

// RegisterKeycloak registers realm officina as an OIDC provider of the S3
// store, replacing a registration with other client IDs or thumbprints, and
// creates or corrects the role auditor-read. It returns the number
// of objects created or updated; a second run returns 0.
func RegisterKeycloak(ctx context.Context, cfg KeycloakConfig, api IdentityAPI) (int, error) {
	s, err := RegisterKeycloakObjects(ctx, cfg, api)
	return s.Changes(), err
}

// RegisterKeycloakObjects is RegisterKeycloak that names the objects it
// created or updated.
func RegisterKeycloakObjects(ctx context.Context, cfg KeycloakConfig, api IdentityAPI) (*summary.Summary, error) {
	s := &summary.Summary{}
	url := "https://" + cfg.host()
	providers, err := api.ListOIDCProviders(ctx)
	if err != nil {
		return s, err
	}
	want := storage.OIDCProvider{URL: url, ClientIDs: cfg.clientIDs(), Thumbprints: cfg.Thumbprints}
	i := slices.IndexFunc(providers, func(p storage.OIDCProvider) bool { return strings.TrimPrefix(p.URL, "https://") == cfg.host() })
	switch {
	case i < 0:
		if err := api.CreateOIDCProvider(ctx, want); err != nil {
			return s, err
		}
		s.Add(summary.Provider, cfg.host(), summary.Created)
	case !sameSet(providers[i].ClientIDs, want.ClientIDs) || !sameSet(lower(providers[i].Thumbprints), lower(want.Thumbprints)):
		// The IAM API has no general update of a provider: it is replaced.
		// Until it is created again the gateway refuses tokens of the realm;
		// a failed creation is repeated by the next run, which finds none.
		if err := api.DeleteOIDCProvider(ctx, providers[i].ARN); err != nil {
			return s, fmt.Errorf("replace OIDC provider %s: %w", cfg.host(), err)
		}
		if err := api.CreateOIDCProvider(ctx, want); err != nil {
			return s, fmt.Errorf("replace OIDC provider %s: %w", cfg.host(), err)
		}
		s.Add(summary.Provider, cfg.host(), summary.Updated)
	}
	role := cfg.auditorRole()
	got, err := api.GetRole(ctx, role.Name)
	if err != nil {
		return s, err
	}
	switch {
	case got == nil:
		if err := api.CreateRole(ctx, role); err != nil {
			return s, err
		}
		s.Add(summary.Role, role.Name, summary.Created)
	case !reflect.DeepEqual(*got, role):
		if err := api.UpdateRole(ctx, role); err != nil {
			return s, err
		}
		s.Add(summary.Role, role.Name, summary.Updated)
	}
	return s, nil
}

// lower returns the hexadecimal thumbprints in lower case.
func lower(vs []string) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = strings.ToLower(v)
	}
	return out
}

// sameSet reports whether a and b hold the same values, in any order.
func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package openbao is the handshake's configuration of the secret store's
// single sign-on and second audit stream: the OIDC auth method on realm
// officina with roles bound to the interactive platform groups, the policy
// officina-admin, no password method, and a check of the two audit devices
// that the secret store's server configuration declares: the file device
// and the http device to the audit collector.
package openbao

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// The OIDC auth method's path and roles.
const (
	oidcPath     = "oidc/"
	defaultRole  = "officina"
	adminRole    = "officina-admin"
	adminPolicy  = "officina-admin"
	clientID     = "openbao"
	secretPath   = "kv/officina/sso/openbao" //nolint:gosec // a secret store path, not a credential
	fileAuditDev = "file/"
	httpAuditDev = "http/"
)

// interactiveGroups are the platform groups that may sign in to the secret
// store (officina-ci has no interactive client).
var interactiveGroups = []string{
	"officina-admin", "officina-tenant-admin", "officina-integrator", "officina-developer",
	"officina-sim-engineer", "officina-viewer", "officina-auditor",
}

// AppliedMetadataKey is the custom metadata key of the OIDC client secret's
// entry holding the fingerprint of the secret last set in the auth method,
// whose configuration never returns it.
const AppliedMetadataKey = "appliedToOpenBao"

// OIDCConfig is the OIDC auth method's configuration.
type OIDCConfig struct {
	DiscoveryURL string
	ClientID     string
	ClientSecret string
	DefaultRole  string
}

// OIDCRole is one role of the OIDC auth method.
type OIDCRole struct {
	Name                string
	BoundClaims         map[string][]string
	GroupsClaim         string
	Policies            []string
	AllowedRedirectURIs []string
}

// AuditDevice is an audit device with its options.
type AuditDevice struct {
	Type    string
	Options map[string]string
}

// API is the part of the secret store's system API the job uses, with a
// token of the handshake's role.
type API interface {
	AuthMethods(ctx context.Context) (map[string]string, error)
	EnableAuth(ctx context.Context, path, typ string) error
	OIDCConfig(ctx context.Context) (*OIDCConfig, error)
	SetOIDCConfig(ctx context.Context, c OIDCConfig) error
	OIDCRoles(ctx context.Context) ([]OIDCRole, error)
	SetOIDCRole(ctx context.Context, r OIDCRole) error
	DeleteOIDCRole(ctx context.Context, name string) error
	Policy(ctx context.Context, name string) (string, error)
	SetPolicy(ctx context.Context, name, policy string) error
	AuditDevices(ctx context.Context) (map[string]AuditDevice, error)
}

// Store reads the client secret the sso job wrote and records next to it
// that the auth method holds it.
type Store interface {
	Read(ctx context.Context, path string) (*storage.Secret, error)
	Write(ctx context.Context, path string, s storage.Secret) error
	storage.MetadataWriter
}

// Config is the input of one run.
type Config struct {
	Zone string
	// CollectorURL is the audit collector's endpoint for the http device.
	CollectorURL string
}

// Result is the outcome of one run.
type Result struct {
	Changes int
	// Summary lists the changed objects by stable name.
	Summary summary.Summary
}

func (r *Result) add(kind, name, action string) {
	r.Changes++
	r.Summary.Add(kind, name, action)
}

func block(path string, caps ...string) string {
	return fmt.Sprintf("path %q {\n  capabilities = [%s]\n}\n", path, `"`+strings.Join(caps, `", "`)+`"`)
}

// AdminPolicy is the policy of officina-admin: the platform's secrets and
// the administration of policies, never the break-glass passwords, the
// hand-over, sudo or the seal.
func AdminPolicy() string {
	var b strings.Builder
	b.WriteString("# officina-admin: administers the platform's secrets and policies.\n")
	all := []string{"create", "read", "update", "delete", "list"}
	b.WriteString(block("kv/data/officina/*", all...))
	b.WriteString(block("kv/metadata/officina/*", all...))
	b.WriteString(block("kv/data/officina/keycloak/break-glass", "deny"))
	b.WriteString(block("kv/data/officina/harbor/admin", "deny"))
	b.WriteString(block("kv/data/officina/handover/*", "deny"))
	b.WriteString(block("sys/policies/acl/*", all...))
	b.WriteString(block("sys/policies/acl/officina-admin", "read", "list"))
	b.WriteString(block("sys/auth", "read"))
	b.WriteString(block("sys/mounts", "read"))
	return b.String()
}

func (c Config) redirectURIs() []string {
	return []string{"https://bao." + c.Zone + "/ui/vault/auth/oidc/oidc/callback", "http://localhost:8250/oidc/callback"}
}

func (c Config) roles() []OIDCRole {
	var others []string
	for _, g := range interactiveGroups {
		if g != adminRole {
			others = append(others, g)
		}
	}
	return []OIDCRole{
		{Name: adminRole, BoundClaims: map[string][]string{"groups": {adminRole}}, GroupsClaim: "groups",
			Policies: []string{adminPolicy}, AllowedRedirectURIs: c.redirectURIs()},
		{Name: defaultRole, BoundClaims: map[string][]string{"groups": others}, GroupsClaim: "groups",
			Policies: []string{"default"}, AllowedRedirectURIs: c.redirectURIs()},
	}
}

// oidcConfig sets the OIDC auth method's configuration when it differs. The
// configuration never returns the client secret: the marker next to the
// secret tells whether the auth method holds the current value.
func oidcConfig(ctx context.Context, cfg Config, api API, store Store, sec *storage.Secret) (bool, error) {
	want := OIDCConfig{DiscoveryURL: "https://keycloak." + cfg.Zone + "/realms/officina", ClientID: clientID,
		ClientSecret: sec.Data["clientSecret"], DefaultRole: defaultRole}
	got, err := api.OIDCConfig(ctx)
	if err != nil {
		return false, err
	}
	if got != nil {
		g := *got
		if g.ClientSecret == "" && sec.Metadata[AppliedMetadataKey] == storage.Fingerprint(want.ClientSecret) {
			g.ClientSecret = want.ClientSecret
		}
		if g == want {
			return false, nil
		}
	}
	if err := api.SetOIDCConfig(ctx, want); err != nil {
		return false, err
	}
	return true, storage.MarkApplied(ctx, store, secretPath, AppliedMetadataKey, *sec, want.ClientSecret)
}

// ApplyClientSecret sets the OIDC client secret the secret store holds,
// after a rotation renewed it.
func ApplyClientSecret(ctx context.Context, cfg Config, api API, store Store) error {
	sec, err := store.Read(ctx, secretPath)
	if err != nil {
		return err
	}
	if sec == nil || sec.Data["clientSecret"] == "" {
		return fmt.Errorf("no client secret at %s", secretPath)
	}
	_, err = oidcConfig(ctx, cfg, api, store, sec)
	return err
}

// Run configures what is missing or differs. A second run changes nothing.
func Run(ctx context.Context, cfg Config, api API, store Store) (Result, error) {
	var res Result
	sec, err := store.Read(ctx, secretPath)
	if err != nil {
		return res, err
	}
	if sec == nil || sec.Data["clientSecret"] == "" {
		return res, fmt.Errorf("no client secret at %s yet; the sso job writes it", secretPath)
	}

	auths, err := api.AuthMethods(ctx)
	if err != nil {
		return res, err
	}
	for p, typ := range auths {
		if typ == "userpass" {
			return res, fmt.Errorf("the password auth method is enabled at %s; it must not be", p)
		}
	}
	if auths[oidcPath] != "oidc" {
		if err := api.EnableAuth(ctx, oidcPath, "oidc"); err != nil {
			return res, err
		}
		res.add(summary.Provider, "auth/"+oidcPath, summary.Created)
	}

	if got, err := api.Policy(ctx, adminPolicy); err != nil {
		return res, err
	} else if got != AdminPolicy() {
		if err := api.SetPolicy(ctx, adminPolicy, AdminPolicy()); err != nil {
			return res, err
		}
		res.add(summary.Policy, adminPolicy, summary.Updated)
	}

	if changed, err := oidcConfig(ctx, cfg, api, store, sec); err != nil {
		return res, err
	} else if changed {
		res.add(summary.Setting, "auth/"+oidcPath+"config", summary.Updated)
	}

	existing, err := api.OIDCRoles(ctx)
	if err != nil {
		return res, err
	}
	byName := map[string]OIDCRole{}
	for _, r := range existing {
		byName[r.Name] = r
	}
	wantRoles := cfg.roles()
	for _, r := range wantRoles {
		if got, ok := byName[r.Name]; ok && reflect.DeepEqual(got, r) {
			continue
		}
		if err := api.SetOIDCRole(ctx, r); err != nil {
			return res, err
		}
		res.add(summary.Role, r.Name, summary.Updated)
	}
	names := slices.Sorted(maps.Keys(byName))
	for _, n := range names {
		if !slices.ContainsFunc(wantRoles, func(r OIDCRole) bool { return r.Name == n }) {
			if err := api.DeleteOIDCRole(ctx, n); err != nil {
				return res, err
			}
			res.add(summary.Role, n, summary.Deleted)
		}
	}

	devs, err := api.AuditDevices(ctx)
	if err != nil {
		return res, err
	}
	// Both audit devices are declared in the secret store's server
	// configuration (it refuses devices created through its API); the job
	// only checks them.
	if d, ok := devs[fileAuditDev]; !ok || d.Type != "file" {
		return res, fmt.Errorf("audit device %s is not the file device that the secret store's server configuration declares", fileAuditDev)
	}
	if d, ok := devs[httpAuditDev]; !ok || d.Type != "http" || d.Options["uri"] != cfg.CollectorURL {
		return res, fmt.Errorf("audit device %s is not the http device to %s that the secret store's server configuration declares",
			httpAuditDev, cfg.CollectorURL)
	}
	return res, nil
}

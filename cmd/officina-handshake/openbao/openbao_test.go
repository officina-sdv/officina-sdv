// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/openbao"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

const zone = "lab1.example.org"

var platformGroups = []string{
	"officina-admin", "officina-tenant-admin", "officina-integrator", "officina-developer",
	"officina-sim-engineer", "officina-viewer", "officina-auditor", "officina-ci",
}

// fakeBao is the secret store's system API: auth methods, the OIDC auth
// method's configuration and roles, ACL policies and audit devices.
type fakeBao struct {
	auths       map[string]string
	oidc        *openbao.OIDCConfig
	roles       map[string]openbao.OIDCRole
	policies    map[string]string
	audits      map[string]openbao.AuditDevice
	auditWrites []string
	writes      int
	// hideSecret makes OIDCConfig leave the client secret out, as the
	// secret store's API does; store persists across runs.
	hideSecret bool
	store      fakeStore
}

func newBao() *fakeBao {
	return &fakeBao{
		auths:    map[string]string{"token/": "token", "kubernetes/": "kubernetes"},
		roles:    map[string]openbao.OIDCRole{},
		policies: map[string]string{"default": "", "external-secrets": "x"},
		// The audit devices declared in the secret store's server
		// configuration.
		audits: map[string]openbao.AuditDevice{
			"file/": {Type: "file", Options: map[string]string{"file_path": "/openbao/audit/audit.log", "mode": "0600"}},
			"http/": {Type: "http", Options: map[string]string{"uri": "https://audit-collector.officina-audit-collector.svc:9880/openbao", "skip_test": "true"}},
		},
	}
}

func (b *fakeBao) AuthMethods(context.Context) (map[string]string, error) {
	return maps.Clone(b.auths), nil
}

func (b *fakeBao) EnableAuth(_ context.Context, path, typ string) error {
	b.writes++
	b.auths[path] = typ
	return nil
}

func (b *fakeBao) OIDCConfig(context.Context) (*openbao.OIDCConfig, error) {
	if b.oidc == nil || !b.hideSecret {
		return b.oidc, nil
	}
	c := *b.oidc
	c.ClientSecret = ""
	return &c, nil
}

func (b *fakeBao) SetOIDCConfig(_ context.Context, c openbao.OIDCConfig) error {
	b.writes++
	b.oidc = &c
	return nil
}

func (b *fakeBao) OIDCRoles(context.Context) ([]openbao.OIDCRole, error) {
	return slices.Collect(maps.Values(b.roles)), nil
}

func (b *fakeBao) SetOIDCRole(_ context.Context, r openbao.OIDCRole) error {
	b.writes++
	b.roles[r.Name] = r
	return nil
}

func (b *fakeBao) DeleteOIDCRole(_ context.Context, name string) error {
	b.writes++
	delete(b.roles, name)
	return nil
}

func (b *fakeBao) Policy(_ context.Context, name string) (string, error) {
	return b.policies[name], nil
}

func (b *fakeBao) SetPolicy(_ context.Context, name, policy string) error {
	b.writes++
	b.policies[name] = policy
	return nil
}

func (b *fakeBao) AuditDevices(context.Context) (map[string]openbao.AuditDevice, error) {
	return maps.Clone(b.audits), nil
}

// EnableAudit answers like the secret store, which refuses audit devices
// created through its API; the job must never call it.
func (b *fakeBao) EnableAudit(_ context.Context, path string, _ openbao.AuditDevice) error {
	b.auditWrites = append(b.auditWrites, path)
	return errors.New("400: cannot enable audit device via API; use declarative, config-based audit device management instead")
}

type fakeStore map[string]storage.Secret

func (s fakeStore) Read(_ context.Context, path string) (*storage.Secret, error) {
	e, ok := s[path]
	if !ok {
		return nil, nil
	}
	return &e, nil
}

func (s fakeStore) Write(_ context.Context, path string, e storage.Secret) error {
	s[path] = e
	return nil
}

func (s fakeStore) WriteMetadata(_ context.Context, path string, md map[string]string) error {
	e, ok := s[path]
	if !ok {
		return errors.New("no entry at " + path)
	}
	e.Metadata = md
	s[path] = e
	return nil
}

func cfg() openbao.Config {
	return openbao.Config{Zone: zone, CollectorURL: "https://audit-collector.officina-audit-collector.svc:9880/openbao"}
}

func store() fakeStore {
	return fakeStore{"kv/officina/sso/openbao": {Data: map[string]string{"clientSecret": "openbao-client-secret"}}}
}

func run(t *testing.T, b *fakeBao) openbao.Result {
	t.Helper()
	if b.store == nil {
		b.store = store()
	}
	res, err := openbao.Run(context.Background(), cfg(), b, b.store)
	if err != nil {
		t.Fatalf("openbao run: %v", err)
	}
	return res
}

func TestOIDCAuthMethod(t *testing.T) {
	b := newBao()
	run(t, b)
	if b.auths["oidc/"] != "oidc" {
		t.Fatalf("auth methods %v, want oidc/", b.auths)
	}
	c := b.oidc
	if c == nil || c.DiscoveryURL != "https://keycloak."+zone+"/realms/officina" || c.ClientID != "openbao" || c.ClientSecret != "openbao-client-secret" {
		t.Fatalf("OIDC config %+v", c)
	}
	if c.DefaultRole == "" || b.roles[c.DefaultRole].Name == "" {
		t.Errorf("default role %q does not exist", c.DefaultRole)
	}
	if len(b.roles) == 0 {
		t.Fatal("no OIDC role")
	}
	for name, r := range b.roles {
		groups := r.BoundClaims["groups"]
		if len(groups) == 0 {
			t.Errorf("role %s has no bound_claims.groups", name)
		}
		for _, g := range groups {
			if !slices.Contains(platformGroups, g) || g == "officina-ci" {
				t.Errorf("role %s binds group %q, which is not an interactive platform group", name, g)
			}
		}
		if r.GroupsClaim != "groups" {
			t.Errorf("role %s groups claim %q", name, r.GroupsClaim)
		}
		for _, u := range r.AllowedRedirectURIs {
			if u != "https://bao."+zone+"/ui/vault/auth/oidc/oidc/callback" && u != "http://localhost:8250/oidc/callback" {
				t.Errorf("role %s redirect URI %q", name, u)
			}
		}
		if slices.Contains(r.Policies, "officina-admin") && !slices.Equal(groups, []string{"officina-admin"}) {
			t.Errorf("role %s grants policy officina-admin to groups %v", name, groups)
		}
	}
	// Only officina-admin gets the admin policy; every other role gets none.
	admin := false
	for _, r := range b.roles {
		if slices.Contains(r.Policies, "officina-admin") {
			admin = true
		}
		for _, p := range r.Policies {
			if p != "officina-admin" && p != "default" {
				t.Errorf("role %s grants policy %s", r.Name, p)
			}
		}
	}
	if !admin {
		t.Error("no role grants policy officina-admin")
	}
}

func TestNoUserpass(t *testing.T) {
	b := newBao()
	run(t, b)
	for p, typ := range b.auths {
		if typ == "userpass" || typ == "ldap" || typ == "approle" {
			t.Errorf("auth method %s (%s) enabled", p, typ)
		}
	}
}

func policyAllows(policy, path, capability string) bool {
	re := regexp.MustCompile(`path\s+"([^"]+)"\s*\{[^}]*?capabilities\s*=\s*\[([^\]]*)\]`)
	best, bestLen, found := "", -1, false
	for _, m := range re.FindAllStringSubmatch(policy, -1) {
		pattern := m[1]
		prefix := strings.TrimSuffix(pattern, "*")
		match := path == pattern || strings.HasSuffix(pattern, "*") && strings.HasPrefix(path, prefix)
		if match && len(prefix) > bestLen {
			best, bestLen, found = m[2], len(prefix), true
		}
	}
	if !found || strings.Contains(best, `"deny"`) {
		return false
	}
	return strings.Contains(best, `"`+capability+`"`)
}

func TestAdminPolicy(t *testing.T) {
	b := newBao()
	run(t, b)
	p := b.policies["officina-admin"]
	if p == "" {
		t.Fatal("policy officina-admin missing")
	}
	for _, c := range []struct {
		path, capability string
		want             bool
	}{
		// The administration probe and the canary probe of the smoke check.
		{"sys/policies/acl/smoke-01", "create", true},
		{"sys/policies/acl/smoke-01", "delete", true},
		{"kv/metadata/officina/smoke/canary", "read", true},
		// Break-glass passwords and the hand-over stay out of reach.
		{"kv/data/officina/keycloak/break-glass", "read", false},
		{"kv/data/officina/harbor/admin", "read", false},
		{"kv/data/officina/handover/first-admin", "read", false},
		// No root-level powers.
		{"sys/seal", "update", false},
		{"auth/token/create-orphan", "update", false},
	} {
		if got := policyAllows(p, c.path, c.capability); got != c.want {
			t.Errorf("policy officina-admin: %s on %s = %v, want %v", c.capability, c.path, got, c.want)
		}
	}
	if strings.Contains(p, `"sudo"`) {
		t.Error("policy officina-admin grants sudo")
	}
}

// The http audit device sends to the collector, and the file device stays.
func TestHTTPAuditDevice(t *testing.T) {
	b := newBao()
	run(t, b)
	if d, ok := b.audits["file/"]; !ok || d.Type != "file" {
		t.Error("the file audit device was removed")
	}
	var http *openbao.AuditDevice
	for _, d := range b.audits {
		if d.Type == "http" {
			http = &d
		}
	}
	if http == nil || http.Options["uri"] != cfg().CollectorURL {
		t.Errorf("http audit device %+v, want uri %s", http, cfg().CollectorURL)
	}
}

func TestSecondRunChangesNothing(t *testing.T) {
	b := newBao()
	if res := run(t, b); res.Changes == 0 {
		t.Fatal("first run reported no change")
	}
	writes := b.writes
	if res := run(t, b); res.Changes != 0 || b.writes != writes {
		t.Errorf("second run: changes %d, writes %d", res.Changes, b.writes-writes)
	}
}

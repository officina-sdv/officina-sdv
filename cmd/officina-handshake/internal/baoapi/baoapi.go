// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package baoapi is the handshake's client of the secret store's system and
// OIDC auth APIs, with the token of the KV client's login. It implements
// openbao.API.
package baoapi

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/kv"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/openbao"
)

// oidcMount is the OIDC auth method's path.
const oidcMount = "auth/oidc"

// Client calls the secret store with a logged-in KV client's token.
type Client struct {
	KV *kv.Client
}

var _ openbao.API = (*Client)(nil)

func (c *Client) get(ctx context.Context, path string, out any) (bool, error) {
	if err := c.KV.Do(ctx, http.MethodGet, path, nil, out); err != nil {
		if kv.NotFound(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// AuthMethods implements openbao.API: path to type.
func (c *Client) AuthMethods(ctx context.Context) (map[string]string, error) {
	var r struct {
		Data map[string]struct {
			Type string `json:"type"`
		} `json:"data"`
	}
	if _, err := c.get(ctx, "sys/auth", &r); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(r.Data))
	for p, m := range r.Data {
		out[p] = m.Type
	}
	return out, nil
}

// EnableAuth implements openbao.API.
func (c *Client) EnableAuth(ctx context.Context, path, typ string) error {
	return c.KV.Do(ctx, http.MethodPost, "sys/auth/"+strings.TrimSuffix(path, "/"), map[string]string{"type": typ}, nil)
}

// OIDCConfig implements openbao.API; the secret store never returns the
// client secret, so ClientSecret is empty. Nil when not configured.
func (c *Client) OIDCConfig(ctx context.Context) (*openbao.OIDCConfig, error) {
	var r struct {
		Data struct {
			DiscoveryURL string `json:"oidc_discovery_url"`
			ClientID     string `json:"oidc_client_id"`
			DefaultRole  string `json:"default_role"`
		} `json:"data"`
	}
	ok, err := c.get(ctx, oidcMount+"/config", &r)
	if err != nil || !ok || r.Data.DiscoveryURL == "" {
		return nil, err
	}
	return &openbao.OIDCConfig{DiscoveryURL: r.Data.DiscoveryURL, ClientID: r.Data.ClientID, DefaultRole: r.Data.DefaultRole}, nil
}

// SetOIDCConfig implements openbao.API.
func (c *Client) SetOIDCConfig(ctx context.Context, o openbao.OIDCConfig) error {
	return c.KV.Do(ctx, http.MethodPost, oidcMount+"/config", map[string]string{
		"oidc_discovery_url": o.DiscoveryURL, "oidc_client_id": o.ClientID, "oidc_client_secret": o.ClientSecret, "default_role": o.DefaultRole,
	}, nil)
}

// SetClientSecret sets a new OIDC client secret and keeps the rest of the
// configuration.
func (c *Client) SetClientSecret(ctx context.Context, secret string) error {
	cur, err := c.OIDCConfig(ctx)
	if err != nil {
		return err
	}
	if cur == nil {
		return fmt.Errorf("the OIDC auth method is not configured")
	}
	cur.ClientSecret = secret
	return c.SetOIDCConfig(ctx, *cur)
}

type roleRep struct {
	RoleType            string         `json:"role_type,omitempty"`
	BoundClaims         map[string]any `json:"bound_claims"`
	GroupsClaim         string         `json:"groups_claim"`
	UserClaim           string         `json:"user_claim,omitempty"`
	TokenPolicies       []string       `json:"token_policies"`
	AllowedRedirectURIs []string       `json:"allowed_redirect_uris"`
}

// OIDCRoles implements openbao.API.
func (c *Client) OIDCRoles(ctx context.Context) ([]openbao.OIDCRole, error) {
	var list struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if _, err := c.get(ctx, oidcMount+"/role?list=true", &list); err != nil {
		return nil, err
	}
	var out []openbao.OIDCRole
	for _, name := range slices.Sorted(slices.Values(list.Data.Keys)) {
		var r struct {
			Data roleRep `json:"data"`
		}
		if _, err := c.get(ctx, oidcMount+"/role/"+name, &r); err != nil {
			return nil, err
		}
		role := openbao.OIDCRole{Name: name, GroupsClaim: r.Data.GroupsClaim, Policies: r.Data.TokenPolicies, AllowedRedirectURIs: r.Data.AllowedRedirectURIs}
		for k, v := range r.Data.BoundClaims {
			if role.BoundClaims == nil {
				role.BoundClaims = map[string][]string{}
			}
			switch t := v.(type) {
			case []any:
				for _, s := range t {
					role.BoundClaims[k] = append(role.BoundClaims[k], fmt.Sprint(s))
				}
			case string:
				role.BoundClaims[k] = []string{t}
			}
		}
		out = append(out, role)
	}
	return out, nil
}

// SetOIDCRole implements openbao.API.
func (c *Client) SetOIDCRole(ctx context.Context, r openbao.OIDCRole) error {
	claims := make(map[string]any, len(r.BoundClaims))
	for k, v := range maps.All(r.BoundClaims) {
		claims[k] = v
	}
	return c.KV.Do(ctx, http.MethodPost, oidcMount+"/role/"+r.Name, roleRep{RoleType: "oidc", BoundClaims: claims, GroupsClaim: r.GroupsClaim,
		UserClaim: "sub", TokenPolicies: r.Policies, AllowedRedirectURIs: r.AllowedRedirectURIs}, nil)
}

// DeleteOIDCRole implements openbao.API.
func (c *Client) DeleteOIDCRole(ctx context.Context, name string) error {
	return c.KV.Do(ctx, http.MethodDelete, oidcMount+"/role/"+name, nil, nil)
}

// Policy implements openbao.API; empty when the policy does not exist.
func (c *Client) Policy(ctx context.Context, name string) (string, error) {
	var r struct {
		Data struct {
			Policy string `json:"policy"`
		} `json:"data"`
	}
	if _, err := c.get(ctx, "sys/policies/acl/"+name, &r); err != nil {
		return "", err
	}
	return r.Data.Policy, nil
}

// SetPolicy implements openbao.API.
func (c *Client) SetPolicy(ctx context.Context, name, policy string) error {
	return c.KV.Do(ctx, http.MethodPut, "sys/policies/acl/"+name, map[string]string{"policy": policy}, nil)
}

// AuditDevices implements openbao.API.
func (c *Client) AuditDevices(ctx context.Context) (map[string]openbao.AuditDevice, error) {
	var r struct {
		Data map[string]struct {
			Type    string            `json:"type"`
			Options map[string]string `json:"options"`
		} `json:"data"`
	}
	if _, err := c.get(ctx, "sys/audit", &r); err != nil {
		return nil, err
	}
	out := make(map[string]openbao.AuditDevice, len(r.Data))
	for p, d := range r.Data {
		out[p] = openbao.AuditDevice{Type: d.Type, Options: d.Options}
	}
	return out, nil
}

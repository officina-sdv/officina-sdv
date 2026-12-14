// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package keycloak

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
)

// Client attributes.
const (
	attrPKCE         = "pkce.code.challenge.method"
	attrDevice       = "oauth2.device.authorization.grant.enabled"
	attrLifespan     = "access.token.lifespan"
	attrRotatedUntil = "client.secret.rotated.expiration.time"
)

type clientRep struct {
	ID                        string            `json:"id,omitempty"`
	ClientID                  string            `json:"clientId"`
	Protocol                  string            `json:"protocol,omitempty"`
	Enabled                   bool              `json:"enabled"`
	PublicClient              bool              `json:"publicClient"`
	ClientAuthenticatorType   string            `json:"clientAuthenticatorType,omitempty"`
	StandardFlowEnabled       bool              `json:"standardFlowEnabled"`
	ImplicitFlowEnabled       bool              `json:"implicitFlowEnabled"`
	DirectAccessGrantsEnabled bool              `json:"directAccessGrantsEnabled"`
	ServiceAccountsEnabled    bool              `json:"serviceAccountsEnabled"`
	RedirectURIs              []string          `json:"redirectUris"`
	Attributes                map[string]string `json:"attributes,omitempty"`
	DefaultClientScopes       []string          `json:"defaultClientScopes,omitempty"`
}

// client returns the client's representation or nil.
func (a *Admin) client(ctx context.Context, realm, clientID string) (*clientRep, error) {
	var out []clientRep
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/clients?clientId="+esc(clientID), nil, &out); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].ClientID == clientID {
			return &out[i], nil
		}
	}
	return nil, nil
}

func (a *Admin) clientUUID(ctx context.Context, realm, clientID string) (string, error) {
	c, err := a.client(ctx, realm, clientID)
	if err != nil {
		return "", err
	}
	if c == nil {
		return "", fmt.Errorf("no client %s in realm %s", clientID, realm)
	}
	return c.ID, nil
}

// Client implements sso.Admin.
func (a *Admin) Client(ctx context.Context, realm, clientID string) (*sso.Client, error) {
	rep, err := a.client(ctx, realm, clientID)
	if err != nil || rep == nil {
		return nil, err
	}
	c := sso.Client{
		ClientID: rep.ClientID, Public: rep.PublicClient, StandardFlow: rep.StandardFlowEnabled,
		DirectAccessGrants: rep.DirectAccessGrantsEnabled, ServiceAccount: rep.ServiceAccountsEnabled,
		PKCE: rep.Attributes[attrPKCE] == "S256", DeviceGrant: rep.Attributes[attrDevice] == "true",
	}
	if len(rep.RedirectURIs) > 0 {
		c.RedirectURIs = rep.RedirectURIs
	}
	c.AccessTokenLifespan, _ = strconv.Atoi(rep.Attributes[attrLifespan])
	for _, s := range rep.DefaultClientScopes {
		if slices.Contains(managedScopes, s) {
			c.DefaultScopes = append(c.DefaultScopes, s)
		}
	}
	if rep.ServiceAccountsEnabled {
		if c.ServiceAccountRealmRoles, c.ServiceAccountClientRoles, err = a.serviceAccountRoles(ctx, realm, rep.ID); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

// PutClient implements sso.Admin: it creates or updates the client, sets
// its managed default scopes and its service account's roles.
func (a *Admin) PutClient(ctx context.Context, realm string, c sso.Client) error {
	have, err := a.client(ctx, realm, c.ClientID)
	if err != nil {
		return err
	}
	rep := clientRep{
		ClientID: c.ClientID, Protocol: "openid-connect", Enabled: true, PublicClient: c.Public,
		StandardFlowEnabled: c.StandardFlow, DirectAccessGrantsEnabled: c.DirectAccessGrants,
		ServiceAccountsEnabled: c.ServiceAccount, RedirectURIs: c.RedirectURIs,
		Attributes: map[string]string{attrPKCE: "", attrDevice: strconv.FormatBool(c.DeviceGrant), attrLifespan: ""},
	}
	if rep.RedirectURIs == nil {
		rep.RedirectURIs = []string{}
	}
	if !c.Public {
		rep.ClientAuthenticatorType = "client-secret"
	}
	if c.PKCE {
		rep.Attributes[attrPKCE] = "S256"
	}
	if c.AccessTokenLifespan > 0 {
		rep.Attributes[attrLifespan] = strconv.Itoa(c.AccessTokenLifespan)
	}
	var id string
	if have == nil {
		loc, err := a.do(ctx, http.MethodPost, "/"+esc(realm)+"/clients", rep, nil)
		if err != nil {
			return err
		}
		if id = lastSegment(loc); loc == "" {
			if id, err = a.clientUUID(ctx, realm, c.ClientID); err != nil {
				return err
			}
		}
	} else {
		id = have.ID
		for k, v := range have.Attributes {
			if _, ok := rep.Attributes[k]; !ok {
				rep.Attributes[k] = v
			}
		}
		rep.ID = id
		if _, err := a.do(ctx, http.MethodPut, "/"+esc(realm)+"/clients/"+esc(id), rep, nil); err != nil {
			return err
		}
	}
	if err := a.defaultScopes(ctx, realm, id, c.DefaultScopes); err != nil {
		return err
	}
	if c.ServiceAccount {
		return a.setServiceAccountRoles(ctx, realm, id, c.ServiceAccountRealmRoles, c.ServiceAccountClientRoles)
	}
	return nil
}

// defaultScopes assigns the wanted managed scopes and removes the other
// managed ones; built-in default scopes stay as they are.
func (a *Admin) defaultScopes(ctx context.Context, realm, id string, want []string) error {
	var scopes []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/client-scopes", nil, &scopes); err != nil {
		return err
	}
	for _, s := range scopes {
		if !slices.Contains(managedScopes, s.Name) {
			continue
		}
		p := "/" + esc(realm) + "/clients/" + esc(id) + "/default-client-scopes/" + esc(s.ID)
		if slices.Contains(want, s.Name) {
			if _, err := a.do(ctx, http.MethodPut, p, nil, nil); err != nil {
				return err
			}
		} else if _, err := a.do(ctx, http.MethodDelete, p, nil, nil); err != nil && !notFound(err) {
			return err
		}
	}
	return nil
}

// DeleteClient implements sso.Admin.
func (a *Admin) DeleteClient(ctx context.Context, realm, clientID string) error {
	c, err := a.client(ctx, realm, clientID)
	if err != nil || c == nil {
		return err
	}
	_, err = a.do(ctx, http.MethodDelete, "/"+esc(realm)+"/clients/"+esc(c.ID), nil, nil)
	return err
}

type secretRep struct {
	Value string `json:"value"`
}

// ClientSecret implements sso.Admin; a missing client has no secret.
func (a *Admin) ClientSecret(ctx context.Context, realm, clientID string) (string, error) {
	c, err := a.client(ctx, realm, clientID)
	if err != nil || c == nil {
		return "", err
	}
	var s secretRep
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/clients/"+esc(c.ID)+"/client-secret", nil, &s); err != nil {
		return "", err
	}
	return s.Value, nil
}

// RegenerateClientSecret implements sso.Admin.
func (a *Admin) RegenerateClientSecret(ctx context.Context, realm, clientID string) (string, error) {
	id, err := a.clientUUID(ctx, realm, clientID)
	if err != nil {
		return "", err
	}
	var s secretRep
	if _, err := a.do(ctx, http.MethodPost, "/"+esc(realm)+"/clients/"+esc(id)+"/client-secret", nil, &s); err != nil {
		return "", err
	}
	if s.Value == "" {
		return "", fmt.Errorf("client %s: no secret returned", clientID)
	}
	return s.Value, nil
}

// RotateClientSecret implements rotation.Keycloak: with the realm's
// secret-rotation policy, a new secret keeps the previous one valid until
// the returned time.
func (a *Admin) RotateClientSecret(ctx context.Context, realm, clientID string) (string, time.Time, error) {
	secret, err := a.RegenerateClientSecret(ctx, realm, clientID)
	if err != nil {
		return "", time.Time{}, err
	}
	c, err := a.client(ctx, realm, clientID)
	if err != nil || c == nil {
		return secret, time.Time{}, err
	}
	var until time.Time
	if s, err := strconv.ParseInt(c.Attributes[attrRotatedUntil], 10, 64); err == nil {
		until = time.Unix(s, 0)
	}
	return secret, until, nil
}

// --- service accounts and role mappings -----------------------------------

type roleRep struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type mappingsRep struct {
	RealmMappings  []roleRep `json:"realmMappings"`
	ClientMappings map[string]struct {
		Mappings []roleRep `json:"mappings"`
	} `json:"clientMappings"`
}

func (m mappingsRep) split(realm string) ([]string, map[string][]string) {
	var realmRoles []string
	for _, r := range m.RealmMappings {
		if !defaultRole(realm, r.Name) {
			realmRoles = append(realmRoles, r.Name)
		}
	}
	var clientRoles map[string][]string
	for client, cm := range m.ClientMappings {
		for _, r := range cm.Mappings {
			if clientRoles == nil {
				clientRoles = map[string][]string{}
			}
			clientRoles[client] = append(clientRoles[client], r.Name)
		}
	}
	return realmRoles, clientRoles
}

func (a *Admin) serviceAccountUser(ctx context.Context, realm, id string) (string, error) {
	var u struct {
		ID string `json:"id"`
	}
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/clients/"+esc(id)+"/service-account-user", nil, &u); err != nil {
		return "", err
	}
	return u.ID, nil
}

func (a *Admin) serviceAccountRoles(ctx context.Context, realm, id string) ([]string, map[string][]string, error) {
	uid, err := a.serviceAccountUser(ctx, realm, id)
	if err != nil {
		return nil, nil, err
	}
	var m mappingsRep
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/users/"+esc(uid)+"/role-mappings", nil, &m); err != nil {
		return nil, nil, err
	}
	r, c := m.split(realm)
	return r, c, nil
}

func (a *Admin) setServiceAccountRoles(ctx context.Context, realm, id string, realmRoles []string, clientRoles map[string][]string) error {
	uid, err := a.serviceAccountUser(ctx, realm, id)
	if err != nil {
		return err
	}
	return a.setMappings(ctx, realm, "/"+esc(realm)+"/users/"+esc(uid)+"/role-mappings", realmRoles, clientRoles)
}

// setMappings makes the direct role mappings below base (a user's or a
// group's) equal the wanted ones; built-in realm roles are left alone.
func (a *Admin) setMappings(ctx context.Context, realm, base string, realmRoles []string, clientRoles map[string][]string) error {
	var m mappingsRep
	if _, err := a.do(ctx, http.MethodGet, base, nil, &m); err != nil {
		return err
	}
	haveRealm, haveClient := m.split(realm)
	var add, remove []roleRep
	for _, name := range realmRoles {
		if slices.Contains(haveRealm, name) {
			continue
		}
		var r roleRep
		if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/roles/"+esc(name), nil, &r); err != nil {
			return err
		}
		add = append(add, r)
	}
	for _, r := range m.RealmMappings {
		if slices.Contains(haveRealm, r.Name) && !slices.Contains(realmRoles, r.Name) {
			remove = append(remove, r)
		}
	}
	if len(add) > 0 {
		if _, err := a.do(ctx, http.MethodPost, base+"/realm", add, nil); err != nil {
			return err
		}
	}
	if len(remove) > 0 {
		if _, err := a.do(ctx, http.MethodDelete, base+"/realm", remove, nil); err != nil {
			return err
		}
	}
	clients := map[string]bool{}
	for c := range clientRoles {
		clients[c] = true
	}
	for c := range haveClient {
		clients[c] = true
	}
	for client := range clients {
		cid, err := a.clientUUID(ctx, realm, client)
		if err != nil {
			return err
		}
		var add, remove []roleRep
		for _, name := range clientRoles[client] {
			if slices.Contains(haveClient[client], name) {
				continue
			}
			var r roleRep
			if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/clients/"+esc(cid)+"/roles/"+esc(name), nil, &r); err != nil {
				return err
			}
			add = append(add, r)
		}
		for _, r := range m.ClientMappings[client].Mappings {
			if !slices.Contains(clientRoles[client], r.Name) {
				remove = append(remove, r)
			}
		}
		if len(add) > 0 {
			if _, err := a.do(ctx, http.MethodPost, base+"/clients/"+esc(cid), add, nil); err != nil {
				return err
			}
		}
		if len(remove) > 0 {
			if _, err := a.do(ctx, http.MethodDelete, base+"/clients/"+esc(cid), remove, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package keycloak is the handshake's client of the identity provider's
// token endpoint and admin REST API. It implements sso.Connector and
// sso.Admin, and rotation.Keycloak. Reads return only what the handshake
// manages: built-in roles, client scopes and default scopes are left out,
// so a comparison with the wanted state is stable. Errors name the method,
// the path and the status, never a secret.
package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
)

// managedScopes are the client scopes the handshake creates and assigns.
var managedScopes = []string{"groups", "kubernetes", sso.STSScope(sso.BootloaderClient), sso.STSScope(sso.ConformanceClient)}

// StatusError is an error response of the identity provider.
type StatusError struct {
	Method, Path string
	Status       int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("identity provider %s %s: %d %s", e.Method, e.Path, e.Status, http.StatusText(e.Status))
}

func notFound(err error) bool {
	var s *StatusError
	return errors.As(err, &s) && s.Status == http.StatusNotFound
}

// Connector logs in to realm master.
type Connector struct {
	BaseURL string
	HTTP    *http.Client
}

var _ sso.Connector = Connector{}

// AsUser implements sso.Connector with the password grant of admin-cli.
func (c Connector) AsUser(ctx context.Context, username, password string) (sso.Admin, error) {
	return c.login(ctx, url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {username}, "password": {password}})
}

// AsClient implements sso.Connector with the client-credentials grant.
func (c Connector) AsClient(ctx context.Context, clientID, secret string) (sso.Admin, error) {
	return c.login(ctx, url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}})
}

// Rotator logs in with a client and returns the session as a client
// secret rotator.
func (c Connector) Rotator(ctx context.Context, clientID, secret string) (*Admin, error) {
	return c.login(ctx, url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}})
}

func (c Connector) login(ctx context.Context, form url.Values) (*Admin, error) {
	base := strings.TrimSuffix(c.BaseURL, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/realms/master/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("identity provider login: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("identity provider login as %s: %s", form.Get("client_id"), resp.Status)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil || tok.AccessToken == "" {
		return nil, errors.New("identity provider login returned no access token")
	}
	return &Admin{base: base, http: hc, token: tok.AccessToken}, nil
}

// Admin is a logged-in admin session.
type Admin struct {
	base  string
	http  *http.Client
	token string
}

var _ sso.Admin = (*Admin)(nil)

// do calls the admin API below /admin/realms; it returns the Location
// header of a create.
func (a *Admin) do(ctx context.Context, method, p string, body, out any) (string, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return "", err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+"/admin/realms"+p, rd)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/json")
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("identity provider %s %s: %w", method, strip(p), err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 300 {
		return "", &StatusError{Method: method, Path: strip(p), Status: resp.StatusCode}
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return "", fmt.Errorf("identity provider %s %s: response: %w", method, strip(p), err)
		}
	}
	return resp.Header.Get("Location"), nil
}

// strip drops the query, which may carry a user name or attribute.
func strip(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i]
	}
	return p
}

func esc(s string) string { return url.PathEscape(s) }

func lastSegment(location string) string { return path.Base(location) }

// --- realms ---------------------------------------------------------------

type realmRep struct {
	Realm                     string `json:"realm"`
	Enabled                   *bool  `json:"enabled,omitempty"`
	EventsEnabled             *bool  `json:"eventsEnabled,omitempty"`
	AdminEventsEnabled        *bool  `json:"adminEventsEnabled,omitempty"`
	AdminEventsDetailsEnabled *bool  `json:"adminEventsDetailsEnabled,omitempty"`
	AdminPermissionsEnabled   *bool  `json:"adminPermissionsEnabled,omitempty"`
}

func ptr(b bool) *bool { return &b }

func val(b *bool) bool { return b != nil && *b }

// defaultRole reports the roles every user of a realm holds.
func defaultRole(realm, name string) bool {
	switch name {
	case "offline_access", "uma_authorization", "default-roles-" + realm:
		return true
	}
	return false
}

// builtInRole reports the roles the identity provider creates itself.
func builtInRole(realm, name string) bool {
	if defaultRole(realm, name) {
		return true
	}
	return realm == sso.MasterRealm && (name == "admin" || name == "create-realm")
}

// Realm implements sso.Admin.
func (a *Admin) Realm(ctx context.Context, name string) (*sso.Realm, error) {
	var rep realmRep
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(name), nil, &rep); err != nil {
		if notFound(err) {
			return nil, nil
		}
		return nil, err
	}
	r := sso.Realm{Name: rep.Realm, Enabled: val(rep.Enabled), LoginEvents: val(rep.EventsEnabled), AdminEvents: val(rep.AdminEventsEnabled),
		AdminEventDetails: val(rep.AdminEventsDetailsEnabled), AdminPermissionsEnabled: val(rep.AdminPermissionsEnabled)}
	var roles []struct {
		Name string `json:"name"`
	}
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(name)+"/roles", nil, &roles); err != nil {
		return nil, err
	}
	for _, role := range roles {
		if !builtInRole(name, role.Name) {
			r.Roles = append(r.Roles, role.Name)
		}
	}
	scopes, err := a.scopes(ctx, name)
	if err != nil {
		return nil, err
	}
	for _, s := range scopes {
		if slices.Contains(managedScopes, s.Name) {
			r.Scopes = append(r.Scopes, s.toScope())
		}
	}
	if r.ClientPolicies, err = a.clientPolicies(ctx, name); err != nil {
		return nil, err
	}
	return &r, nil
}

// PutRealm implements sso.Admin: it creates the realm when missing, then
// sets its switches, creates missing roles, the managed client scopes and
// the client policies. Nothing it does not manage is removed.
func (a *Admin) PutRealm(ctx context.Context, r sso.Realm) error {
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(r.Name), nil, nil); notFound(err) {
		if _, err := a.do(ctx, http.MethodPost, "", realmRep{Realm: r.Name, Enabled: ptr(r.Enabled)}, nil); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	rep := realmRep{Realm: r.Name, Enabled: ptr(r.Enabled), EventsEnabled: ptr(r.LoginEvents), AdminEventsEnabled: ptr(r.AdminEvents),
		AdminEventsDetailsEnabled: ptr(r.AdminEventDetails), AdminPermissionsEnabled: ptr(r.AdminPermissionsEnabled)}
	if _, err := a.do(ctx, http.MethodPut, "/"+esc(r.Name), rep, nil); err != nil {
		return err
	}
	if r.LoginEvents {
		if err := a.loginEventTypes(ctx, r.Name); err != nil {
			return err
		}
	}
	have, err := a.Realm(ctx, r.Name)
	if err != nil {
		return err
	}
	for _, role := range r.Roles {
		if have != nil && slices.Contains(have.Roles, role) {
			continue
		}
		if _, err := a.do(ctx, http.MethodPost, "/"+esc(r.Name)+"/roles", map[string]string{"name": role}, nil); err != nil {
			return err
		}
	}
	for _, s := range r.Scopes {
		if err := a.putScope(ctx, r.Name, s); err != nil {
			return err
		}
	}
	return a.putClientPolicies(ctx, r.Name, r.ClientPolicies)
}

// loginEventTypes keeps LOGIN among the saved event types, which the
// break-glass rotation reads.
func (a *Admin) loginEventTypes(ctx context.Context, realm string) error {
	var cfg map[string]any
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/events/config", nil, &cfg); err != nil {
		return err
	}
	types, _ := cfg["enabledEventTypes"].([]any)
	if len(types) == 0 {
		return nil // an empty list saves every event type
	}
	for _, t := range types {
		if t == "LOGIN" {
			return nil
		}
	}
	cfg["enabledEventTypes"] = append(types, "LOGIN")
	_, err := a.do(ctx, http.MethodPut, "/"+esc(realm)+"/events/config", cfg, nil)
	return err
}

// --- client scopes --------------------------------------------------------

type mapperRep struct {
	ID             string            `json:"id,omitempty"`
	Name           string            `json:"name"`
	Protocol       string            `json:"protocol"`
	ProtocolMapper string            `json:"protocolMapper"`
	Config         map[string]string `json:"config"`
}

type scopeRep struct {
	ID              string            `json:"id,omitempty"`
	Name            string            `json:"name"`
	Protocol        string            `json:"protocol"`
	Attributes      map[string]string `json:"attributes,omitempty"`
	ProtocolMappers []mapperRep       `json:"protocolMappers,omitempty"`
}

const (
	groupMapper    = "oidc-group-membership-mapper"
	audienceMapper = "oidc-audience-mapper"
	claimMapper    = "oidc-hardcoded-claim-mapper"
	clientIDClaim  = "client_id"
)

func (s scopeRep) toScope() sso.ClientScope {
	out := sso.ClientScope{Name: s.Name}
	for _, m := range s.ProtocolMappers {
		switch m.ProtocolMapper {
		case groupMapper:
			out.GroupsClaim = true
			out.FullGroupPath = m.Config["full.path"] == "true"
		case audienceMapper:
			out.Audience = m.Config["included.custom.audience"]
		case claimMapper:
			if m.Config["claim.name"] != clientIDClaim {
				continue
			}
			out.ClientIDClaim = m.Config["claim.value"]
		default:
			continue
		}
		out.IDToken = out.IDToken || m.Config["id.token.claim"] == "true"
		out.AccessToken = out.AccessToken || m.Config["access.token.claim"] == "true"
	}
	return out
}

func mappers(s sso.ClientScope) []mapperRep {
	tokens := map[string]string{"id.token.claim": strconv.FormatBool(s.IDToken), "access.token.claim": strconv.FormatBool(s.AccessToken)}
	var out []mapperRep
	if s.GroupsClaim {
		c := map[string]string{"claim.name": "groups", "full.path": strconv.FormatBool(s.FullGroupPath), "userinfo.token.claim": "true"}
		for k, v := range tokens {
			c[k] = v
		}
		out = append(out, mapperRep{Name: "groups", Protocol: "openid-connect", ProtocolMapper: groupMapper, Config: c})
	}
	if s.Audience != "" {
		c := map[string]string{"included.custom.audience": s.Audience}
		for k, v := range tokens {
			c[k] = v
		}
		out = append(out, mapperRep{Name: "audience-" + s.Audience, Protocol: "openid-connect", ProtocolMapper: audienceMapper, Config: c})
	}
	if s.ClientIDClaim != "" {
		c := map[string]string{"claim.name": clientIDClaim, "claim.value": s.ClientIDClaim, "jsonType.label": "String", "userinfo.token.claim": "false"}
		for k, v := range tokens {
			c[k] = v
		}
		out = append(out, mapperRep{Name: clientIDClaim, Protocol: "openid-connect", ProtocolMapper: claimMapper, Config: c})
	}
	return out
}

func (a *Admin) scopes(ctx context.Context, realm string) ([]scopeRep, error) {
	var out []scopeRep
	_, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/client-scopes", nil, &out)
	return out, err
}

func (a *Admin) putScope(ctx context.Context, realm string, s sso.ClientScope) error {
	all, err := a.scopes(ctx, realm)
	if err != nil {
		return err
	}
	want := scopeRep{Name: s.Name, Protocol: "openid-connect", Attributes: map[string]string{"include.in.token.scope": "true"}, ProtocolMappers: mappers(s)}
	i := slices.IndexFunc(all, func(r scopeRep) bool { return r.Name == s.Name })
	if i < 0 {
		_, err := a.do(ctx, http.MethodPost, "/"+esc(realm)+"/client-scopes", want, nil)
		return err
	}
	have := all[i]
	base := "/" + esc(realm) + "/client-scopes/" + esc(have.ID) + "/protocol-mappers/models"
	for _, m := range have.ProtocolMappers {
		if _, err := a.do(ctx, http.MethodDelete, base+"/"+esc(m.ID), nil, nil); err != nil {
			return err
		}
	}
	for _, m := range want.ProtocolMappers {
		if _, err := a.do(ctx, http.MethodPost, base, m, nil); err != nil {
			return err
		}
	}
	return nil
}

// --- client policies ------------------------------------------------------

type executorRep struct {
	Executor      string         `json:"executor"`
	Configuration map[string]any `json:"configuration"`
}

type profileRep struct {
	Name        string        `json:"name"`
	Description string        `json:"description,omitempty"`
	Executors   []executorRep `json:"executors"`
}

type conditionRep struct {
	Condition     string         `json:"condition"`
	Configuration map[string]any `json:"configuration"`
}

type policyRep struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Enabled     bool           `json:"enabled"`
	Conditions  []conditionRep `json:"conditions"`
	Profiles    []string       `json:"profiles"`
}

// clientPolicies maps each realm policy to the profile of the same name,
// which holds its executors. A condition "name:value" sets the condition's
// type list to [value].
func (a *Admin) clientPolicies(ctx context.Context, realm string) ([]sso.ClientPolicy, error) {
	var pol struct {
		Policies []policyRep `json:"policies"`
	}
	var prof struct {
		Profiles []profileRep `json:"profiles"`
	}
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/client-policies/policies", nil, &pol); err != nil {
		return nil, err
	}
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/client-policies/profiles", nil, &prof); err != nil {
		return nil, err
	}
	var out []sso.ClientPolicy
	for _, p := range pol.Policies {
		cp := sso.ClientPolicy{Name: p.Name}
		for _, c := range p.Conditions {
			types, _ := c.Configuration["type"].([]any)
			for _, t := range types {
				cp.Conditions = append(cp.Conditions, c.Condition+":"+fmt.Sprint(t))
			}
		}
		for _, pr := range prof.Profiles {
			if pr.Name != p.Name {
				continue
			}
			for _, e := range pr.Executors {
				cfg := map[string]string{}
				for k, v := range e.Configuration {
					cfg[k] = fmt.Sprint(v)
				}
				cp.Executors = append(cp.Executors, sso.Executor{Provider: e.Executor, Config: cfg})
			}
		}
		out = append(out, cp)
	}
	return out, nil
}

func (a *Admin) putClientPolicies(ctx context.Context, realm string, want []sso.ClientPolicy) error {
	var pol struct {
		Policies []policyRep `json:"policies"`
	}
	var prof struct {
		Profiles []profileRep `json:"profiles"`
	}
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/client-policies/policies", nil, &pol); err != nil {
		return err
	}
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/client-policies/profiles", nil, &prof); err != nil {
		return err
	}
	for _, w := range want {
		pr := profileRep{Name: w.Name}
		for _, e := range w.Executors {
			cfg := map[string]any{}
			for k, v := range e.Config {
				cfg[k] = v
			}
			pr.Executors = append(pr.Executors, executorRep{Executor: e.Provider, Configuration: cfg})
		}
		prof.Profiles = slices.DeleteFunc(prof.Profiles, func(p profileRep) bool { return p.Name == w.Name })
		prof.Profiles = append(prof.Profiles, pr)
		p := policyRep{Name: w.Name, Enabled: true, Profiles: []string{w.Name}}
		for _, c := range w.Conditions {
			name, value, _ := strings.Cut(c, ":")
			p.Conditions = append(p.Conditions, conditionRep{Condition: name, Configuration: map[string]any{"type": []string{value}}})
		}
		pol.Policies = slices.DeleteFunc(pol.Policies, func(q policyRep) bool { return q.Name == w.Name })
		pol.Policies = append(pol.Policies, p)
	}
	if _, err := a.do(ctx, http.MethodPut, "/"+esc(realm)+"/client-policies/profiles", prof, nil); err != nil {
		return err
	}
	_, err := a.do(ctx, http.MethodPut, "/"+esc(realm)+"/client-policies/policies", pol, nil)
	return err
}

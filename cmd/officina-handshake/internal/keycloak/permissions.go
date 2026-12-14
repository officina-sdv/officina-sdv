// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package keycloak

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
)

// Fine-grained admin permissions live in the authorization settings of the
// realm's admin-permissions client. Each permission names its resources by
// ID and grants them to a user policy that holds one client's service
// account; the policy's name carries the client ID.
const (
	adminPermissionsClient = "admin-permissions"
	policyPrefix           = "officina-service-account-"
)

type permissionRep struct {
	ID               string   `json:"id,omitempty"`
	Name             string   `json:"name"`
	Type             string   `json:"type,omitempty"`
	ResourceType     string   `json:"resourceType,omitempty"`
	Resources        []string `json:"resources,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	Policies         []string `json:"policies,omitempty"`
	DecisionStrategy string   `json:"decisionStrategy,omitempty"`
}

type namedRep struct {
	ID   string `json:"id"`
	Alt  string `json:"_id"`
	Name string `json:"name"`
}

func (n namedRep) id() string {
	if n.ID != "" {
		return n.ID
	}
	return n.Alt
}

func (a *Admin) authzBase(ctx context.Context, realm string) (string, error) {
	id, err := a.clientUUID(ctx, realm, adminPermissionsClient)
	if err != nil {
		return "", fmt.Errorf("fine-grained admin permissions are off in realm %s: %w", realm, err)
	}
	return "/" + esc(realm) + "/clients/" + esc(id) + "/authz/resource-server", nil
}

// AdminPermissions implements sso.Admin: the scope permissions with their
// group names, scopes and the client whose service account they grant.
func (a *Admin) AdminPermissions(ctx context.Context, realm string) ([]sso.AdminPermission, error) {
	c, err := a.client(ctx, realm, adminPermissionsClient)
	if err != nil || c == nil {
		return nil, err
	}
	base := "/" + esc(realm) + "/clients/" + esc(c.ID) + "/authz/resource-server"
	var perms []permissionRep
	if _, err := a.do(ctx, http.MethodGet, base+"/permission?max=-1", nil, &perms); err != nil {
		return nil, err
	}
	var out []sso.AdminPermission
	for _, p := range perms {
		var detail permissionRep
		if _, err := a.do(ctx, http.MethodGet, base+"/permission/scope/"+esc(p.ID), nil, &detail); err != nil {
			return nil, err
		}
		ap := sso.AdminPermission{Name: p.Name, ResourceType: detail.ResourceType}
		var res, scopes, pols []namedRep
		if _, err := a.do(ctx, http.MethodGet, base+"/permission/"+esc(p.ID)+"/resources", nil, &res); err != nil {
			return nil, err
		}
		if _, err := a.do(ctx, http.MethodGet, base+"/permission/"+esc(p.ID)+"/scopes", nil, &scopes); err != nil {
			return nil, err
		}
		if _, err := a.do(ctx, http.MethodGet, base+"/policy/"+esc(p.ID)+"/associatedPolicies", nil, &pols); err != nil {
			return nil, err
		}
		for _, r := range res {
			name, err := a.resourceName(ctx, realm, ap.ResourceType, r.Name)
			if err != nil {
				return nil, err
			}
			ap.Resources = append(ap.Resources, name)
		}
		for _, s := range scopes {
			ap.Scopes = append(ap.Scopes, s.Name)
		}
		for _, pol := range pols {
			if id, ok := strings.CutPrefix(pol.Name, policyPrefix); ok {
				ap.ServiceAccountOf = id
			}
		}
		out = append(out, ap)
	}
	return out, nil
}

// resourceName maps a group's ID to its name; other types keep the ID.
func (a *Admin) resourceName(ctx context.Context, realm, typ, id string) (string, error) {
	if typ != "Groups" {
		return id, nil
	}
	var g groupRep
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/groups/"+esc(id), nil, &g); err != nil {
		if notFound(err) {
			return id, nil
		}
		return "", err
	}
	return g.Name, nil
}

// PutAdminPermission implements sso.Admin.
func (a *Admin) PutAdminPermission(ctx context.Context, realm string, p sso.AdminPermission) error {
	base, err := a.authzBase(ctx, realm)
	if err != nil {
		return err
	}
	policyID, err := a.serviceAccountPolicy(ctx, realm, base, p.ServiceAccountOf)
	if err != nil {
		return err
	}
	rep := permissionRep{Name: p.Name, Type: "scope", ResourceType: p.ResourceType, Scopes: slices.Clone(p.Scopes),
		Policies: []string{policyID}, DecisionStrategy: "UNANIMOUS"}
	for _, r := range p.Resources {
		id := r
		if p.ResourceType == "Groups" {
			g, err := a.groupRep(ctx, realm, r)
			if err != nil {
				return err
			}
			if g == nil {
				return fmt.Errorf("permission %s: no group %s", p.Name, r)
			}
			id = g.ID
		}
		rep.Resources = append(rep.Resources, id)
	}
	existing, err := a.permissionID(ctx, base, p.Name)
	if err != nil {
		return err
	}
	if existing == "" {
		_, err = a.do(ctx, http.MethodPost, base+"/permission/scope", rep, nil)
		return err
	}
	rep.ID = existing
	_, err = a.do(ctx, http.MethodPut, base+"/permission/scope/"+esc(existing), rep, nil)
	return err
}

// DeleteAdminPermission implements sso.Admin.
func (a *Admin) DeleteAdminPermission(ctx context.Context, realm, name string) error {
	base, err := a.authzBase(ctx, realm)
	if err != nil {
		return err
	}
	id, err := a.permissionID(ctx, base, name)
	if err != nil || id == "" {
		return err
	}
	_, err = a.do(ctx, http.MethodDelete, base+"/permission/"+esc(id), nil, nil)
	return err
}

func (a *Admin) permissionID(ctx context.Context, base, name string) (string, error) {
	var perms []permissionRep
	if _, err := a.do(ctx, http.MethodGet, base+"/permission?max=-1&name="+url.QueryEscape(name), nil, &perms); err != nil {
		return "", err
	}
	for _, p := range perms {
		if p.Name == name {
			return p.ID, nil
		}
	}
	return "", nil
}

// serviceAccountPolicy returns the user policy holding the client's service
// account, created when missing.
func (a *Admin) serviceAccountPolicy(ctx context.Context, realm, base, clientID string) (string, error) {
	name := policyPrefix + clientID
	var pols []namedRep
	if _, err := a.do(ctx, http.MethodGet, base+"/policy?max=-1&name="+url.QueryEscape(name), nil, &pols); err != nil {
		return "", err
	}
	for _, p := range pols {
		if p.Name == name {
			return p.id(), nil
		}
	}
	cid, err := a.clientUUID(ctx, realm, clientID)
	if err != nil {
		return "", err
	}
	uid, err := a.serviceAccountUser(ctx, realm, cid)
	if err != nil {
		return "", err
	}
	var created namedRep
	if _, err := a.do(ctx, http.MethodPost, base+"/policy/user", map[string]any{"name": name, "users": []string{uid}, "logic": "POSITIVE"}, &created); err != nil {
		return "", err
	}
	return created.id(), nil
}

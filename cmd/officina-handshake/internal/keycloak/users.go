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
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
)

// --- groups ---------------------------------------------------------------

type groupRep struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

func (a *Admin) topGroups(ctx context.Context, realm string) ([]groupRep, error) {
	var out []groupRep
	_, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/groups?briefRepresentation=true&max=1000", nil, &out)
	return out, err
}

func (a *Admin) groupRep(ctx context.Context, realm, name string) (*groupRep, error) {
	all, err := a.topGroups(ctx, realm)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Name == name {
			return &all[i], nil
		}
	}
	return nil, nil
}

func (a *Admin) withRoles(ctx context.Context, realm string, g groupRep) (sso.Group, error) {
	var m mappingsRep
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/groups/"+esc(g.ID)+"/role-mappings", nil, &m); err != nil {
		return sso.Group{}, err
	}
	r, c := m.split(realm)
	return sso.Group{Name: g.Name, RealmRoles: r, ClientRoles: c}, nil
}

// Group implements sso.Admin for a top-level group.
func (a *Admin) Group(ctx context.Context, realm, name string) (*sso.Group, error) {
	g, err := a.groupRep(ctx, realm, name)
	if err != nil || g == nil {
		return nil, err
	}
	out, err := a.withRoles(ctx, realm, *g)
	return &out, err
}

// Groups implements sso.Admin: the top-level groups with their roles.
func (a *Admin) Groups(ctx context.Context, realm string) ([]sso.Group, error) {
	all, err := a.topGroups(ctx, realm)
	if err != nil {
		return nil, err
	}
	out := make([]sso.Group, 0, len(all))
	for _, g := range all {
		sg, err := a.withRoles(ctx, realm, g)
		if err != nil {
			return nil, err
		}
		out = append(out, sg)
	}
	return out, nil
}

// PutGroup implements sso.Admin: it creates the group when missing and sets
// its direct role mappings.
func (a *Admin) PutGroup(ctx context.Context, realm string, g sso.Group) error {
	have, err := a.groupRep(ctx, realm, g.Name)
	if err != nil {
		return err
	}
	var id string
	if have == nil {
		loc, err := a.do(ctx, http.MethodPost, "/"+esc(realm)+"/groups", groupRep{Name: g.Name}, nil)
		if err != nil {
			return err
		}
		if id = lastSegment(loc); loc == "" {
			created, err := a.groupRep(ctx, realm, g.Name)
			if err != nil || created == nil {
				return fmt.Errorf("group %s not found after its creation: %w", g.Name, err)
			}
			id = created.ID
		}
	} else {
		id = have.ID
	}
	return a.setMappings(ctx, realm, "/"+esc(realm)+"/groups/"+esc(id)+"/role-mappings", g.RealmRoles, g.ClientRoles)
}

// DeleteGroup implements sso.Admin.
func (a *Admin) DeleteGroup(ctx context.Context, realm, name string) error {
	g, err := a.groupRep(ctx, realm, name)
	if err != nil || g == nil {
		return err
	}
	_, err = a.do(ctx, http.MethodDelete, "/"+esc(realm)+"/groups/"+esc(g.ID), nil, nil)
	return err
}

// --- users ----------------------------------------------------------------

type userRep struct {
	ID              string              `json:"id,omitempty"`
	Username        string              `json:"username"`
	Email           string              `json:"email,omitempty"`
	FirstName       string              `json:"firstName,omitempty"`
	LastName        string              `json:"lastName,omitempty"`
	Enabled         bool                `json:"enabled"`
	EmailVerified   bool                `json:"emailVerified,omitempty"`
	Attributes      map[string][]string `json:"attributes,omitempty"`
	RequiredActions []string            `json:"requiredActions,omitempty"`
	Groups          []string            `json:"groups,omitempty"`
}

func (u userRep) toUser() sso.User {
	out := sso.User{ID: u.ID, Username: u.Username, Email: u.Email, Enabled: u.Enabled, RequiredActions: u.RequiredActions,
		DisplayName: strings.TrimSpace(u.FirstName + " " + u.LastName)}
	for k, v := range u.Attributes {
		if len(v) > 0 {
			if out.Attributes == nil {
				out.Attributes = map[string]string{}
			}
			out.Attributes[k] = v[0]
		}
	}
	return out
}

// fromUser splits the display name at its first space into first and last
// name; joining them gives the display name back.
func fromUser(u sso.User) userRep {
	first, last, _ := strings.Cut(u.DisplayName, " ")
	rep := userRep{ID: u.ID, Username: u.Username, Email: u.Email, FirstName: first, LastName: last, Enabled: u.Enabled,
		EmailVerified: u.Email != "", RequiredActions: u.RequiredActions}
	for k, v := range u.Attributes {
		if rep.Attributes == nil {
			rep.Attributes = map[string][]string{}
		}
		rep.Attributes[k] = []string{v}
	}
	for _, g := range u.Groups {
		rep.Groups = append(rep.Groups, "/"+strings.TrimPrefix(g, "/"))
	}
	return rep
}

// UserByUsername implements sso.Admin.
func (a *Admin) UserByUsername(ctx context.Context, realm, username string) (*sso.User, error) {
	var out []userRep
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/users?exact=true&briefRepresentation=false&username="+url.QueryEscape(username), nil, &out); err != nil {
		return nil, err
	}
	for _, u := range out {
		if strings.EqualFold(u.Username, username) {
			su := u.toUser()
			return &su, nil
		}
	}
	return nil, nil
}

// UsersByAttribute implements sso.Admin.
func (a *Admin) UsersByAttribute(ctx context.Context, realm, key, value string) ([]sso.User, error) {
	var out []userRep
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/users?briefRepresentation=false&q="+url.QueryEscape(key+":"+value), nil, &out); err != nil {
		return nil, err
	}
	var users []sso.User
	for _, u := range out {
		if slices.Contains(u.Attributes[key], value) {
			users = append(users, u.toUser())
		}
	}
	return users, nil
}

// PutUser implements sso.Admin: it creates the user (with its groups) when
// it has no ID and updates it otherwise. Custom attributes need the realm's
// user profile to keep unmanaged attributes, which it turns on for
// administrators.
func (a *Admin) PutUser(ctx context.Context, realm string, u sso.User) (sso.User, error) {
	if len(u.Attributes) > 0 {
		if err := a.unmanagedAttributes(ctx, realm); err != nil {
			return sso.User{}, err
		}
	}
	rep := fromUser(u)
	if u.ID == "" {
		loc, err := a.do(ctx, http.MethodPost, "/"+esc(realm)+"/users", rep, nil)
		if err != nil {
			return sso.User{}, err
		}
		u.ID = lastSegment(loc)
		if loc == "" {
			got, err := a.UserByUsername(ctx, realm, u.Username)
			if err != nil || got == nil {
				return sso.User{}, fmt.Errorf("user not found after its creation: %w", err)
			}
			u.ID = got.ID
		}
		return u, nil
	}
	rep.Groups = nil
	_, err := a.do(ctx, http.MethodPut, "/"+esc(realm)+"/users/"+esc(u.ID), rep, nil)
	return u, err
}

func (a *Admin) unmanagedAttributes(ctx context.Context, realm string) error {
	var prof map[string]any
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/users/profile", nil, &prof); err != nil {
		return err
	}
	switch prof["unmanagedAttributePolicy"] {
	case "ADMIN_EDIT", "ENABLED":
		return nil
	}
	prof["unmanagedAttributePolicy"] = "ADMIN_EDIT"
	_, err := a.do(ctx, http.MethodPut, "/"+esc(realm)+"/users/profile", prof, nil)
	return err
}

// DeleteUser implements sso.Admin.
func (a *Admin) DeleteUser(ctx context.Context, realm, id string) error {
	_, err := a.do(ctx, http.MethodDelete, "/"+esc(realm)+"/users/"+esc(id), nil, nil)
	return err
}

// SetPassword implements sso.Admin.
func (a *Admin) SetPassword(ctx context.Context, realm, userID, password string, temporary bool) error {
	_, err := a.do(ctx, http.MethodPut, "/"+esc(realm)+"/users/"+esc(userID)+"/reset-password",
		map[string]any{"type": "password", "value": password, "temporary": temporary}, nil)
	return err
}

// loginsPage is the page size of the login event listing.
const loginsPage = 100

// LoginsSince returns the time of every saved login event of a user after
// since, reading the events page by page (newest first) until one is
// older.
func (a *Admin) LoginsSince(ctx context.Context, realm, userID string, since time.Time) ([]time.Time, error) {
	var out []time.Time
	from := url.QueryEscape(since.UTC().Format("2006-01-02"))
	for first := 0; ; first += loginsPage {
		var events []struct {
			Time int64 `json:"time"`
		}
		p := fmt.Sprintf("/%s/events?type=LOGIN&user=%s&dateFrom=%s&first=%d&max=%d", esc(realm), url.QueryEscape(userID), from, first, loginsPage)
		if _, err := a.do(ctx, http.MethodGet, p, nil, &events); err != nil {
			return nil, err
		}
		older := false
		for _, e := range events {
			t := time.UnixMilli(e.Time).UTC()
			if t.After(since) {
				out = append(out, t)
			} else {
				older = true
			}
		}
		if older || len(events) < loginsPage {
			return out, nil
		}
	}
}

// LastLogin implements sso.Admin from the realm's saved login events; zero
// when none is saved.
func (a *Admin) LastLogin(ctx context.Context, realm, userID string) (time.Time, error) {
	var events []struct {
		Time int64 `json:"time"`
	}
	if _, err := a.do(ctx, http.MethodGet, "/"+esc(realm)+"/events?type=LOGIN&max=1&user="+url.QueryEscape(userID), nil, &events); err != nil {
		return time.Time{}, err
	}
	var last time.Time
	for _, e := range events {
		if t := time.UnixMilli(e.Time); t.After(last) {
			last = t
		}
	}
	return last, nil
}

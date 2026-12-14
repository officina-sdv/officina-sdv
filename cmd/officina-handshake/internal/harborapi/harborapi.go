// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package harborapi is the handshake's client of the image registry's REST
// API, logged in as the local admin with basic authentication. It
// implements harbor.Connector and harbor.API. Errors name the method, the
// path and the status, never a secret.
package harborapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
)

// roleIDs are the registry's project roles.
var roleIDs = map[string]int{"projectAdmin": 1, "developer": 2, "guest": 3, "maintainer": 4, "limitedGuest": 5}

func roleName(id int) string {
	for n, i := range roleIDs {
		if i == id {
			return n
		}
	}
	return strconv.Itoa(id)
}

// oidcGroupType is the member group type of an OIDC group.
const oidcGroupType = 3

// Connector logs in to the registry.
type Connector struct {
	BaseURL string
	HTTP    *http.Client
}

var _ harbor.Connector = Connector{}

// Login implements harbor.Connector and checks the credentials.
func (c Connector) Login(ctx context.Context, username, password string) (harbor.API, error) {
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	cl := &Client{base: strings.TrimSuffix(c.BaseURL, "/") + "/api/v2.0", http: hc, user: username, password: password}
	var me struct {
		UserID int `json:"user_id"`
	}
	if err := cl.do(ctx, http.MethodGet, "/users/current", nil, &me); err != nil {
		return nil, fmt.Errorf("registry login as %s: %w", username, err)
	}
	cl.userID = me.UserID
	return cl, nil
}

// Client is a logged-in session.
type Client struct {
	base, user, password string
	userID               int
	http                 *http.Client
}

var _ harbor.API = (*Client)(nil)

// StatusError is an error response of the registry.
type StatusError struct {
	Method, Path string
	Status       int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("registry %s %s: %d %s", e.Method, e.Path, e.Status, http.StatusText(e.Status))
}

func (c *Client) do(ctx context.Context, method, p string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+p, rd)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.user, c.password)
	req.Header.Set("Accept", "application/json")
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("registry %s %s: %w", method, p, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	path := p
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if resp.StatusCode >= 300 {
		return &StatusError{Method: method, Path: path, Status: resp.StatusCode}
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("registry %s %s: response: %w", method, path, err)
		}
	}
	return nil
}

type configItem struct {
	Value any `json:"value"`
}

// OIDCConfig implements harbor.API. The registry never returns the client
// secret, so ClientSecret is empty; nil when OIDC is not the auth mode.
func (c *Client) OIDCConfig(ctx context.Context) (*harbor.OIDCConfig, error) {
	var cfg map[string]configItem
	if err := c.do(ctx, http.MethodGet, "/configurations", nil, &cfg); err != nil {
		return nil, err
	}
	str := func(k string) string {
		if s, ok := cfg[k].Value.(string); ok {
			return s
		}
		return ""
	}
	if str("auth_mode") != "oidc_auth" {
		return nil, nil
	}
	verify, _ := cfg["oidc_verify_cert"].Value.(bool)
	return &harbor.OIDCConfig{Endpoint: str("oidc_endpoint"), ClientID: str("oidc_client_id"), Scope: str("oidc_scope"),
		GroupsClaim: str("oidc_groups_claim"), AdminGroup: str("oidc_admin_group"), GroupFilter: str("oidc_group_filter"), VerifyCert: verify}, nil
}

// AuditForwarding implements harbor.API.
func (c *Client) AuditForwarding(ctx context.Context) (string, bool, error) {
	var cfg map[string]configItem
	if err := c.do(ctx, http.MethodGet, "/configurations", nil, &cfg); err != nil {
		return "", false, err
	}
	endpoint, _ := cfg["audit_log_forward_endpoint"].Value.(string)
	skip, _ := cfg["skip_audit_log_database"].Value.(bool)
	return endpoint, !skip, nil
}

// AdminLogins implements harbor.API from the registry's extended audit
// log (its database copy), newest first, at most 100 entries. The registry
// records a login there when it is made through its sign-in form.
func (c *Client) AdminLogins(ctx context.Context) ([]time.Time, error) {
	var logs []struct {
		OpTime string `json:"op_time"`
	}
	q := url.QueryEscape("operation=login,username=admin")
	if err := c.do(ctx, http.MethodGet, "/auditlog-exts?q="+q+"&sort=-op_time&page_size=100", nil, &logs); err != nil {
		return nil, err
	}
	out := make([]time.Time, 0, len(logs))
	for _, l := range logs {
		if t, err := time.Parse(time.RFC3339, l.OpTime); err == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

// SetAuditForwarding implements harbor.API.
func (c *Client) SetAuditForwarding(ctx context.Context, endpoint string) error {
	return c.do(ctx, http.MethodPut, "/configurations", map[string]any{
		"audit_log_forward_endpoint": endpoint, "skip_audit_log_database": false,
	}, nil)
}

// SetOIDCConfig implements harbor.API.
func (c *Client) SetOIDCConfig(ctx context.Context, o harbor.OIDCConfig) error {
	return c.do(ctx, http.MethodPut, "/configurations", map[string]any{
		"auth_mode": "oidc_auth", "oidc_name": "keycloak", "oidc_endpoint": o.Endpoint, "oidc_client_id": o.ClientID,
		"oidc_client_secret": o.ClientSecret, "oidc_scope": o.Scope, "oidc_groups_claim": o.GroupsClaim,
		"oidc_admin_group": o.AdminGroup, "oidc_group_filter": o.GroupFilter, "oidc_verify_cert": o.VerifyCert,
		"oidc_auto_onboard": true, "oidc_user_claim": "preferred_username",
	}, nil)
}

// Projects implements harbor.API.
func (c *Client) Projects(ctx context.Context) ([]string, error) {
	var out []struct {
		Name string `json:"name"`
	}
	if err := c.do(ctx, http.MethodGet, "/projects?page_size=100", nil, &out); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(out))
	for _, p := range out {
		names = append(names, p.Name)
	}
	return names, nil
}

type memberRep struct {
	ID         int    `json:"id"`
	EntityName string `json:"entity_name"`
	EntityType string `json:"entity_type"`
	RoleID     int    `json:"role_id"`
}

func (c *Client) members(ctx context.Context, project string) ([]memberRep, error) {
	var out []memberRep
	err := c.do(ctx, http.MethodGet, "/projects/"+url.PathEscape(project)+"/members?page_size=100", nil, &out)
	return out, err
}

// Members implements harbor.API: the group members only.
func (c *Client) Members(ctx context.Context, project string) ([]harbor.Member, error) {
	all, err := c.members(ctx, project)
	if err != nil {
		return nil, err
	}
	var out []harbor.Member
	for _, m := range all {
		if m.EntityType == "g" {
			out = append(out, harbor.Member{Group: m.EntityName, Role: roleName(m.RoleID)})
		}
	}
	return out, nil
}

// SetMember implements harbor.API.
func (c *Client) SetMember(ctx context.Context, project string, m harbor.Member) error {
	role, ok := roleIDs[m.Role]
	if !ok {
		return fmt.Errorf("unknown project role %q", m.Role)
	}
	all, err := c.members(ctx, project)
	if err != nil {
		return err
	}
	base := "/projects/" + url.PathEscape(project) + "/members"
	for _, have := range all {
		if have.EntityType == "g" && have.EntityName == m.Group {
			return c.do(ctx, http.MethodPut, base+"/"+strconv.Itoa(have.ID), map[string]int{"role_id": role}, nil)
		}
	}
	return c.do(ctx, http.MethodPost, base, map[string]any{"role_id": role,
		"member_group": map[string]any{"group_name": m.Group, "group_type": oidcGroupType}}, nil)
}

// RemoveMember implements harbor.API.
func (c *Client) RemoveMember(ctx context.Context, project, group string) error {
	all, err := c.members(ctx, project)
	if err != nil {
		return err
	}
	for _, have := range all {
		if have.EntityType == "g" && have.EntityName == group {
			return c.do(ctx, http.MethodDelete, "/projects/"+url.PathEscape(project)+"/members/"+strconv.Itoa(have.ID), nil, nil)
		}
	}
	return nil
}

type accessRep struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
}

type permissionRep struct {
	Kind      string      `json:"kind"`
	Namespace string      `json:"namespace"`
	Access    []accessRep `json:"access"`
}

type robotRep struct {
	ID          int64           `json:"id"`
	Name        string          `json:"name"`
	Level       string          `json:"level"`
	Duration    int             `json:"duration"`
	Disable     bool            `json:"disable"`
	ExpiresAt   int64           `json:"expires_at"`
	Permissions []permissionRep `json:"permissions"`
	Secret      string          `json:"secret,omitempty"`
}

func (r robotRep) toRobot() harbor.Robot {
	out := harbor.Robot{ID: r.ID, Name: r.Name, Level: r.Level, ExpiresAt: time.Unix(r.ExpiresAt, 0).UTC()}
	for _, p := range r.Permissions {
		perm := harbor.Permission{Project: p.Namespace}
		for _, a := range p.Access {
			if a.Resource == "repository" {
				perm.Access = append(perm.Access, a.Action)
			}
		}
		// The job lists pull before push; the registry keeps its own order.
		slices.Sort(perm.Access)
		out.Permissions = append(out.Permissions, perm)
	}
	return out
}

func permissions(r harbor.Robot) []permissionRep {
	var out []permissionRep
	for _, p := range r.Permissions {
		rep := permissionRep{Kind: "project", Namespace: p.Project}
		for _, a := range p.Access {
			rep.Access = append(rep.Access, accessRep{Resource: "repository", Action: a})
		}
		out = append(out, rep)
	}
	return out
}

// Robots implements harbor.API.
func (c *Client) Robots(ctx context.Context) ([]harbor.Robot, error) {
	var out []robotRep
	if err := c.do(ctx, http.MethodGet, "/robots?page_size=100", nil, &out); err != nil {
		return nil, err
	}
	robots := make([]harbor.Robot, 0, len(out))
	for _, r := range out {
		robots = append(robots, r.toRobot())
	}
	return robots, nil
}

// CreateRobot implements harbor.API. The registry prefixes the name with
// "robot$"; a name given with the prefix is sent without it.
func (c *Client) CreateRobot(ctx context.Context, r harbor.Robot, durationDays int) (harbor.Robot, string, error) {
	req := robotRep{Name: strings.TrimPrefix(r.Name, "robot$"), Level: r.Level, Duration: durationDays, Permissions: permissions(r)}
	var created robotRep
	if err := c.do(ctx, http.MethodPost, "/robots", req, &created); err != nil {
		return harbor.Robot{}, "", err
	}
	out := harbor.Robot{ID: created.ID, Name: created.Name, Level: r.Level, Permissions: r.Permissions, ExpiresAt: time.Unix(created.ExpiresAt, 0).UTC()}
	return out, created.Secret, nil
}

// RefreshRobot implements harbor.API: the expiry restarts at durationDays
// and the registry generates a new secret.
func (c *Client) RefreshRobot(ctx context.Context, id int64, durationDays int) (harbor.Robot, string, error) {
	p := "/robots/" + strconv.FormatInt(id, 10)
	var have robotRep
	if err := c.do(ctx, http.MethodGet, p, nil, &have); err != nil {
		return harbor.Robot{}, "", err
	}
	have.Duration, have.Disable, have.Secret = durationDays, false, ""
	if err := c.do(ctx, http.MethodPut, p, have, nil); err != nil {
		return harbor.Robot{}, "", err
	}
	var sec struct {
		Secret string `json:"secret"`
	}
	if err := c.do(ctx, http.MethodPatch, p, map[string]string{"secret": ""}, &sec); err != nil {
		return harbor.Robot{}, "", err
	}
	if err := c.do(ctx, http.MethodGet, p, nil, &have); err != nil {
		return harbor.Robot{}, "", err
	}
	return have.toRobot(), sec.Secret, nil
}

// DeleteRobot implements harbor.API.
func (c *Client) DeleteRobot(ctx context.Context, id int64) error {
	return c.do(ctx, http.MethodDelete, "/robots/"+strconv.FormatInt(id, 10), nil, nil)
}

// SetAdminPassword implements harbor.API for the logged-in admin; the
// session continues with the new password.
func (c *Client) SetAdminPassword(ctx context.Context, password string) error {
	if err := c.do(ctx, http.MethodPut, "/users/"+strconv.Itoa(c.userID)+"/password",
		map[string]string{"old_password": c.password, "new_password": password}, nil); err != nil {
		return err
	}
	c.password = password
	return nil
}

// OIDCUsers implements harbor.API: the users onboarded through OIDC.
func (c *Client) OIDCUsers(ctx context.Context) ([]string, error) {
	var out []struct {
		Username string          `json:"username"`
		OIDC     json.RawMessage `json:"oidc_user_meta"`
	}
	if err := c.do(ctx, http.MethodGet, "/users?page_size=100", nil, &out); err != nil {
		return nil, err
	}
	var users []string
	for _, u := range out {
		if len(u.OIDC) > 0 && string(u.OIDC) != "null" {
			users = append(users, u.Username)
		}
	}
	return users, nil
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package rgw

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

const iamVersion = "2010-05-08"

// iam sends one IAM action as a form POST and decodes the XML response.
func (c *Client) iam(ctx context.Context, action string, params url.Values, out any) error {
	form := url.Values{"Action": {action}, "Version": {iamVersion}}
	for k, vs := range params {
		form[k] = vs
	}
	h := http.Header{}
	h.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	data, err := c.do(ctx, action, http.MethodPost, "/", nil, h, []byte(form.Encode()), "iam")
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := xml.Unmarshal(data, out); err != nil {
		return fmt.Errorf("rgw %s: response: %w", action, err)
	}
	return nil
}

// policyJSON encodes a policy document; decodePolicy accepts the document as
// RGW returns it, URL-encoded or plain.
func policyJSON(p storage.PolicyDocument) (string, error) {
	b, err := json.Marshal(p)
	return string(b), err
}

func decodePolicy(s string) (storage.PolicyDocument, error) {
	var p storage.PolicyDocument
	if u, err := url.QueryUnescape(s); err == nil {
		s = u
	}
	err := json.Unmarshal([]byte(s), &p)
	return p, err
}

// ListOIDCProviders implements storage.RGW.
func (c *Client) ListOIDCProviders(ctx context.Context) ([]storage.OIDCProvider, error) {
	var list struct {
		ARNs []string `xml:"ListOpenIDConnectProvidersResult>OpenIDConnectProviderList>member>Arn"`
	}
	if err := c.iam(ctx, "ListOpenIDConnectProviders", nil, &list); err != nil {
		return nil, err
	}
	out := make([]storage.OIDCProvider, 0, len(list.ARNs))
	for _, arn := range list.ARNs {
		var p struct {
			URL         string   `xml:"GetOpenIDConnectProviderResult>Url"`
			ClientIDs   []string `xml:"GetOpenIDConnectProviderResult>ClientIDList>member"`
			Thumbprints []string `xml:"GetOpenIDConnectProviderResult>ThumbprintList>member"`
		}
		if err := c.iam(ctx, "GetOpenIDConnectProvider", url.Values{"OpenIDConnectProviderArn": {arn}}, &p); err != nil {
			return nil, err
		}
		out = append(out, storage.OIDCProvider{ARN: arn, URL: p.URL, ClientIDs: p.ClientIDs, Thumbprints: p.Thumbprints})
	}
	return out, nil
}

// DeleteOIDCProvider removes a registered provider by its ARN.
func (c *Client) DeleteOIDCProvider(ctx context.Context, arn string) error {
	return c.iam(ctx, "DeleteOpenIDConnectProvider", url.Values{"OpenIDConnectProviderArn": {arn}}, nil)
}

// CreateOIDCProvider implements storage.RGW.
func (c *Client) CreateOIDCProvider(ctx context.Context, p storage.OIDCProvider) error {
	params := url.Values{"Url": {p.URL}}
	for i, id := range p.ClientIDs {
		params.Set("ClientIDList.member."+strconv.Itoa(i+1), id)
	}
	for i, t := range p.Thumbprints {
		params.Set("ThumbprintList.member."+strconv.Itoa(i+1), t)
	}
	return c.iam(ctx, "CreateOpenIDConnectProvider", params, nil)
}

// rolePolicyName is the name of each role's single inline policy.
func rolePolicyName(role string) string { return role }

// GetRole implements storage.RGW.
func (c *Client) GetRole(ctx context.Context, name string) (*storage.Role, error) {
	var r struct {
		Trust      string `xml:"GetRoleResult>Role>AssumeRolePolicyDocument"`
		MaxSession int    `xml:"GetRoleResult>Role>MaxSessionDuration"`
	}
	if err := c.iam(ctx, "GetRole", url.Values{"RoleName": {name}}, &r); err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	trust, err := decodePolicy(r.Trust)
	if err != nil {
		return nil, fmt.Errorf("rgw GetRole %s: trust policy: %w", name, err)
	}
	role := &storage.Role{Name: name, Trust: trust, MaxSessionDuration: r.MaxSession}
	var p struct {
		Document string `xml:"GetRolePolicyResult>PolicyDocument"`
	}
	err = c.iam(ctx, "GetRolePolicy", url.Values{"RoleName": {name}, "PolicyName": {rolePolicyName(name)}}, &p)
	switch {
	case isNotFound(err):
		return role, nil
	case err != nil:
		return nil, err
	}
	if role.Policy, err = decodePolicy(p.Document); err != nil {
		return nil, fmt.Errorf("rgw GetRolePolicy %s: %w", name, err)
	}
	return role, nil
}

func (c *Client) putRolePolicy(ctx context.Context, r storage.Role) error {
	doc, err := policyJSON(r.Policy)
	if err != nil {
		return err
	}
	return c.iam(ctx, "PutRolePolicy", url.Values{"RoleName": {r.Name}, "PolicyName": {rolePolicyName(r.Name)}, "PolicyDocument": {doc}}, nil)
}

// CreateRole implements storage.RGW.
func (c *Client) CreateRole(ctx context.Context, r storage.Role) error {
	trust, err := policyJSON(r.Trust)
	if err != nil {
		return err
	}
	params := url.Values{"RoleName": {r.Name}, "Path": {"/"}, "AssumeRolePolicyDocument": {trust},
		"MaxSessionDuration": {strconv.Itoa(r.MaxSessionDuration)}}
	if err := c.iam(ctx, "CreateRole", params, nil); err != nil {
		return err
	}
	return c.putRolePolicy(ctx, r)
}

// UpdateRole implements storage.RGW: trust policy, maximum session and the
// inline policy.
func (c *Client) UpdateRole(ctx context.Context, r storage.Role) error {
	trust, err := policyJSON(r.Trust)
	if err != nil {
		return err
	}
	if err := c.iam(ctx, "UpdateAssumeRolePolicy", url.Values{"RoleName": {r.Name}, "PolicyDocument": {trust}}, nil); err != nil {
		return err
	}
	if err := c.iam(ctx, "UpdateRole", url.Values{"RoleName": {r.Name}, "MaxSessionDuration": {strconv.Itoa(r.MaxSessionDuration)}}, nil); err != nil {
		return err
	}
	return c.putRolePolicy(ctx, r)
}

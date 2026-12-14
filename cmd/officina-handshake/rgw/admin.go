// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package rgw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

type adminKey struct {
	User      string `json:"user"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

type adminUser struct {
	UserID      string     `json:"user_id"`
	DisplayName string     `json:"display_name"`
	Keys        []adminKey `json:"keys"`
}

func (c *Client) admin(ctx context.Context, op, method string, q url.Values) ([]byte, error) {
	q.Set("format", "json")
	return c.do(ctx, op, method, "/admin/user", q, nil, nil, "s3")
}

// userPolicyName is the name of each static user's single inline policy.
const userPolicyName = "officina"

func (c *Client) getUser(ctx context.Context, uid string) (*adminUser, error) {
	data, err := c.admin(ctx, "GetUser "+uid, http.MethodGet, url.Values{"uid": {uid}})
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	var u adminUser
	if err := json.Unmarshal(data, &u); err != nil {
		return nil, fmt.Errorf("rgw GetUser %s: %w", uid, err)
	}
	return &u, nil
}

// GetUser implements storage.RGW, with the user's inline policy.
func (c *Client) GetUser(ctx context.Context, uid string) (*storage.User, error) {
	u, err := c.getUser(ctx, uid)
	if err != nil || u == nil {
		return nil, err
	}
	out := &storage.User{UID: u.UserID, DisplayName: u.DisplayName}
	var p struct {
		Document string `xml:"GetUserPolicyResult>PolicyDocument"`
	}
	err = c.iam(ctx, "GetUserPolicy", url.Values{"UserName": {uid}, "PolicyName": {userPolicyName}}, &p)
	switch {
	case isNotFound(err):
		return out, nil
	case err != nil:
		return nil, err
	}
	if out.Policy, err = decodePolicy(p.Document); err != nil {
		return nil, fmt.Errorf("rgw GetUserPolicy %s: %w", uid, err)
	}
	return out, nil
}

// CreateUser implements storage.RGW: the user without a key, then its
// inline policy.
func (c *Client) CreateUser(ctx context.Context, u storage.User) error {
	q := url.Values{"uid": {u.UID}, "display-name": {u.DisplayName}, "generate-key": {"false"}}
	if _, err := c.admin(ctx, "CreateUser "+u.UID, http.MethodPut, q); err != nil {
		return err
	}
	return c.PutUserPolicy(ctx, u)
}

// PutUserPolicy implements storage.RGW: the user's single inline policy,
// replaced as a whole.
func (c *Client) PutUserPolicy(ctx context.Context, u storage.User) error {
	doc, err := policyJSON(u.Policy)
	if err != nil {
		return err
	}
	return c.iam(ctx, "PutUserPolicy", url.Values{"UserName": {u.UID}, "PolicyName": {userPolicyName}, "PolicyDocument": {doc}}, nil)
}

// ListKeys implements storage.RGW.
func (c *Client) ListKeys(ctx context.Context, uid string) ([]string, error) {
	u, err := c.getUser(ctx, uid)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, fmt.Errorf("rgw ListKeys: user %s does not exist", uid)
	}
	ids := make([]string, 0, len(u.Keys))
	for _, k := range u.Keys {
		ids = append(ids, k.AccessKey)
	}
	return ids, nil
}

// CreateKey implements storage.RGW: a generated S3 key, told apart from the
// user's existing keys.
func (c *Client) CreateKey(ctx context.Context, uid string) (storage.AccessKey, error) {
	before, err := c.ListKeys(ctx, uid)
	if err != nil {
		return storage.AccessKey{}, err
	}
	q := url.Values{"key": {""}, "uid": {uid}, "key-type": {"s3"}, "generate-key": {"true"}}
	data, err := c.admin(ctx, "CreateKey "+uid, http.MethodPut, q)
	if err != nil {
		return storage.AccessKey{}, err
	}
	var keys []adminKey
	if err := json.Unmarshal(data, &keys); err != nil {
		return storage.AccessKey{}, fmt.Errorf("rgw CreateKey %s: response: %w", uid, err)
	}
	for _, k := range keys {
		if !slices.Contains(before, k.AccessKey) && k.SecretKey != "" {
			return storage.AccessKey{AccessKeyID: k.AccessKey, SecretKey: k.SecretKey}, nil
		}
	}
	return storage.AccessKey{}, errors.New("rgw CreateKey " + uid + ": no new key in the response")
}

// RemoveKey implements storage.RGW.
func (c *Client) RemoveKey(ctx context.Context, uid, accessKeyID string) error {
	q := url.Values{"key": {""}, "uid": {uid}, "access-key": {accessKeyID}}
	_, err := c.admin(ctx, "RemoveKey "+uid, http.MethodDelete, q)
	return err
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AdminSecret is the Rook secret holding the officina-rgw-admin key.
var AdminSecret = Account{Namespace: "rook-ceph", Name: "rook-ceph-object-user-officina-officina-rgw-admin"}

// Admin calls the object store's admin API as officina-rgw-admin.
type Admin struct {
	S3 *S3
}

// RGWAdmin builds an admin client from the officina-rgw-admin secret. The
// key is held in memory only and never printed.
func RGWAdmin(ctx context.Context, k *Kube, endpoint string, client *http.Client) (*Admin, error) {
	sec, err := k.Core.CoreV1().Secrets(AdminSecret.Namespace).Get(ctx, AdminSecret.Name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("secret %s: %w", AdminSecret, err)
	}
	creds := Credentials{AccessKeyID: string(sec.Data["AccessKey"]), SecretAccessKey: string(sec.Data["SecretKey"])}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return nil, fmt.Errorf("secret %s holds no key", AdminSecret)
	}
	return &Admin{S3: &S3{Endpoint: endpoint, Creds: creds, HTTP: client}}, nil
}

// Users lists every RGW user ID.
func (a *Admin) Users(ctx context.Context) ([]string, error) {
	r, err := a.S3.Do(ctx, http.MethodGet, "admin", "metadata/user", url.Values{"format": {"json"}}, nil, nil)
	if err != nil {
		return nil, err
	}
	var uids []string
	if err := json.Unmarshal(r.Body, &uids); err != nil {
		return nil, fmt.Errorf("user list: %w", err)
	}
	sort.Strings(uids)
	return uids, nil
}

// UsersWithKeys lists the users that hold at least one access key.
func (a *Admin) UsersWithKeys(ctx context.Context) ([]string, error) {
	uids, err := a.Users(ctx)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, uid := range uids {
		n, err := a.KeyCount(ctx, uid)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			out = append(out, uid)
		}
	}
	sort.Strings(out)
	return out, nil
}

// CreateUser creates a temporary user with one generated S3 key and returns
// the key, held in memory only.
func (a *Admin) CreateUser(ctx context.Context, uid string) (Credentials, error) {
	r, err := a.S3.Do(ctx, http.MethodPut, "admin", "user", url.Values{
		"uid": {uid}, "display-name": {uid}, "key-type": {"s3"}, "generate-key": {"true"}, "format": {"json"},
	}, nil, nil)
	if err != nil {
		return Credentials{}, err
	}
	var u struct {
		Keys []struct {
			AccessKey string `json:"access_key"`
			SecretKey string `json:"secret_key"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(r.Body, &u); err != nil || len(u.Keys) == 0 {
		return Credentials{}, fmt.Errorf("user %s: no key in the response", uid)
	}
	return Credentials{AccessKeyID: u.Keys[0].AccessKey, SecretAccessKey: u.Keys[0].SecretKey}, nil
}

// DeleteUser deletes a user and its data.
func (a *Admin) DeleteUser(ctx context.Context, uid string) error {
	_, err := a.S3.Do(ctx, http.MethodDelete, "admin", "user", url.Values{"uid": {uid}, "purge-data": {"true"}}, nil, nil)
	return err
}

// KeyCount returns the number of S3 access keys of a user. Only the count
// is kept; the key material of the response is discarded.
func (a *Admin) KeyCount(ctx context.Context, uid string) (int, error) {
	r, err := a.S3.Do(ctx, http.MethodGet, "admin", "user", url.Values{"uid": {uid}, "format": {"json"}}, nil, nil)
	if err != nil {
		return 0, err
	}
	var u struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(r.Body, &u); err != nil {
		return 0, fmt.Errorf("user %s: invalid response", uid)
	}
	return len(u.Keys), nil
}

// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package kv is a minimal client of the secret store's KV version 2 engine
// mounted at kv/, logged in with Kubernetes auth. It implements
// storage.Store. Errors carry the method, the path and the status, never a
// value.
package kv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// Client reaches the secret store.
type Client struct {
	Addr  string
	HTTP  *http.Client
	token string
}

var _ storage.Store = (*Client)(nil)

// StatusError is an error response of the secret store.
type StatusError struct {
	Method, Path string
	Status       int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("secret store %s %s: %d %s", e.Method, e.Path, e.Status, http.StatusText(e.Status))
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.Addr, "/")+"/v1/"+path, rd)
	if err != nil {
		return err
	}
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("X-Vault-Token", c.token)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("secret store %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return &StatusError{Method: method, Path: path, Status: resp.StatusCode}
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("secret store %s %s: response: %w", method, path, err)
		}
	}
	return nil
}

func notFound(err error) bool {
	var s *StatusError
	return errors.As(err, &s) && s.Status == http.StatusNotFound
}

// Login logs in with Kubernetes auth and keeps the token for the run.
func (c *Client) Login(ctx context.Context, role, jwt string) error {
	var r struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := c.do(ctx, http.MethodPost, "auth/kubernetes/login", map[string]string{"role": role, "jwt": jwt}, &r); err != nil {
		return err
	}
	if r.Auth.ClientToken == "" {
		return errors.New("secret store login returned no token")
	}
	c.token = r.Auth.ClientToken
	return nil
}

func paths(p string) (data, metadata string) {
	rest := strings.TrimPrefix(p, "kv/")
	return "kv/data/" + rest, "kv/metadata/" + rest
}

// Read implements storage.Store: the current value and its custom metadata.
func (c *Client) Read(ctx context.Context, path string) (*storage.Secret, error) {
	dataPath, metaPath := paths(path)
	var d struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, dataPath, nil, &d); err != nil {
		if notFound(err) {
			return nil, nil
		}
		return nil, err
	}
	var m struct {
		Data struct {
			Custom map[string]string `json:"custom_metadata"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, metaPath, nil, &m); err != nil && !notFound(err) {
		return nil, err
	}
	return &storage.Secret{Data: d.Data.Data, Metadata: m.Data.Custom}, nil
}

// ErrExists is returned by Create when the entry already has a version.
var ErrExists = errors.New("the entry exists")

// Create writes the first version only (check-and-set 0) and returns
// ErrExists when a version exists. Metadata the secret store would refuse
// is an error before anything is written.
func (c *Client) Create(ctx context.Context, path string, s storage.Secret) error {
	if err := storage.CheckMetadata(path, s.Metadata); err != nil {
		return err
	}
	dataPath, metaPath := paths(path)
	err := c.do(ctx, http.MethodPost, dataPath, map[string]any{"options": map[string]int{"cas": 0}, "data": s.Data}, nil)
	var se *StatusError
	if errors.As(err, &se) && se.Status == http.StatusBadRequest {
		if cur, rerr := c.Read(ctx, path); rerr == nil && cur != nil {
			return ErrExists
		}
	}
	if err != nil {
		return err
	}
	if len(s.Metadata) == 0 {
		return nil
	}
	return c.do(ctx, http.MethodPost, metaPath, map[string]any{"custom_metadata": s.Metadata}, nil)
}

// Delete removes the entry with all its versions; a missing entry is not
// an error.
func (c *Client) Delete(ctx context.Context, path string) error {
	_, metaPath := paths(path)
	if err := c.do(ctx, http.MethodDelete, metaPath, nil, nil); err != nil && !notFound(err) {
		return err
	}
	return nil
}

// Do calls any API path below /v1/ with the run's token; the secret store's
// system API clients use it.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	return c.do(ctx, method, path, body, out)
}

// NotFound reports a 404 response.
func NotFound(err error) bool { return notFound(err) }

// WriteMetadata implements storage.MetadataWriter: it replaces the custom
// metadata of an existing entry and writes no new version of its value. A
// missing entry is an error, so no metadata is left without a value.
func (c *Client) WriteMetadata(ctx context.Context, path string, md map[string]string) error {
	if err := storage.CheckMetadata(path, md); err != nil {
		return err
	}
	_, metaPath := paths(path)
	if err := c.do(ctx, http.MethodGet, metaPath, nil, nil); err != nil {
		if notFound(err) {
			return fmt.Errorf("no entry at %s", path)
		}
		return err
	}
	return c.do(ctx, http.MethodPost, metaPath, map[string]any{"custom_metadata": md}, nil)
}

// Write implements storage.Store: a new version, then its custom metadata.
// Metadata the secret store would refuse is an error before the version is
// written, so no value is left without its metadata.
func (c *Client) Write(ctx context.Context, path string, s storage.Secret) error {
	if err := storage.CheckMetadata(path, s.Metadata); err != nil {
		return err
	}
	dataPath, metaPath := paths(path)
	if err := c.do(ctx, http.MethodPost, dataPath, map[string]any{"data": s.Data}, nil); err != nil {
		return err
	}
	if len(s.Metadata) == 0 {
		return nil
	}
	return c.do(ctx, http.MethodPost, metaPath, map[string]any{"custom_metadata": s.Metadata}, nil)
}

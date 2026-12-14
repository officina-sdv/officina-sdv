// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Client is a minimal OpenBao HTTP API client. Request and response bodies
// may hold secrets; errors carry the method, the path, the status and
// OpenBao's error messages, never a body.
type Client struct {
	addr  string
	http  *http.Client
	token string
}

// NewClient returns a client for the OpenBao API at addr.
func NewClient(addr string, hc *http.Client) *Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{addr: strings.TrimSuffix(addr, "/"), http: hc}
}

// SetToken sets the token sent with every request.
func (c *Client) SetToken(token string) { c.token = token }

// APIError is an error response of OpenBao.
type APIError struct {
	Method string
	Path   string
	Status int
	Errors []string
}

func (e *APIError) Error() string {
	msg := strings.Join(e.Errors, "; ")
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("openbao %s %s: %d: %s", e.Method, e.Path, e.Status, msg)
}

// IsNotFound reports whether err is a 404 of OpenBao.
func IsNotFound(err error) bool {
	var a *APIError
	return errors.As(err, &a) && a.Status == http.StatusNotFound
}

// do sends a request and decodes the JSON response into out (if not nil).
func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	url := c.addr + "/v1/" + path
	if method == "LIST" {
		method, url = http.MethodGet, url+"?list=true"
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return err
	}
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("X-Vault-Token", c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("openbao %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("openbao %s %s: %w", method, path, err)
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(data, &e)
		return &APIError{Method: method, Path: path, Status: resp.StatusCode, Errors: e.Errors}
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("openbao %s %s: response: %w", method, path, err)
		}
	}
	return nil
}

// Initialised reports whether OpenBao is initialised.
func (c *Client) Initialised(ctx context.Context) (bool, error) {
	var r struct {
		Initialised bool `json:"initialized"` //nolint:misspell // OpenBao's field name
	}
	if err := c.do(ctx, http.MethodGet, "sys/init", nil, &r); err != nil {
		return false, err
	}
	return r.Initialised, nil
}

// kvPaths splits a KV path "kv/<rest>" or "<rest>" into its data and metadata
// API paths of the KV version 2 mount at kv/.
func kvPaths(p string) (data, metadata, destroy string) {
	rest := strings.TrimPrefix(p, "kv/")
	return "kv/data/" + rest, "kv/metadata/" + rest, "kv/destroy/" + rest
}

// KVEntry is the current version of a KV entry.
type KVEntry struct {
	Data    map[string]any
	Version int
	Custom  map[string]any
}

// ReadKV reads the current version of a KV entry; a missing entry is a
// not-found error (IsNotFound).
func (c *Client) ReadKV(ctx context.Context, path string) (KVEntry, error) {
	dataPath, _, _ := kvPaths(path)
	var r struct {
		Data struct {
			Data     map[string]any `json:"data"`
			Metadata struct {
				Version int            `json:"version"`
				Custom  map[string]any `json:"custom_metadata"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, dataPath, nil, &r); err != nil {
		return KVEntry{}, err
	}
	return KVEntry{Data: r.Data.Data, Version: r.Data.Metadata.Version, Custom: r.Data.Metadata.Custom}, nil
}

// LoginKubernetes logs in with the Kubernetes auth method and returns the
// client token; the service account token is never logged.
func (c *Client) LoginKubernetes(ctx context.Context, role, jwt string) (string, error) {
	var r struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := c.do(ctx, http.MethodPost, "auth/kubernetes/login", map[string]any{"role": role, "jwt": jwt}, &r); err != nil {
		return "", err
	}
	if r.Auth.ClientToken == "" {
		return "", errors.New("openbao: kubernetes login returned no token")
	}
	return r.Auth.ClientToken, nil
}

// KVExists reports, from its metadata only, whether a KV entry has a current
// version that is not deleted or destroyed.
func (c *Client) KVExists(ctx context.Context, path string) (bool, error) {
	_, metaPath, _ := kvPaths(path)
	var r struct {
		Data struct {
			CurrentVersion int `json:"current_version"`
			Versions       map[string]struct {
				Destroyed    bool   `json:"destroyed"`
				DeletionTime string `json:"deletion_time"`
			} `json:"versions"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, metaPath, nil, &r); err != nil {
		if IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	v, ok := r.Data.Versions[fmt.Sprint(r.Data.CurrentVersion)]
	return ok && !v.Destroyed && v.DeletionTime == "", nil
}

// RotatedAt reads custom_metadata.rotatedAt of a KV entry from its metadata
// only, never its value; ok is false when the entry or the field is missing.
func (c *Client) RotatedAt(ctx context.Context, path string) (time.Time, bool, error) {
	_, metaPath, _ := kvPaths(path)
	var r struct {
		Data struct {
			Custom map[string]string `json:"custom_metadata"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, metaPath, nil, &r); err != nil {
		if IsNotFound(err) {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, err
	}
	v, ok := r.Data.Custom["rotatedAt"]
	if !ok {
		return time.Time{}, false, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("%s: rotatedAt %q is not RFC 3339", path, v)
	}
	return t, true, nil
}

// CreateKV writes the first version of a KV entry (check-and-set 0), so an
// existing entry is never overwritten.
func (c *Client) CreateKV(ctx context.Context, path string, data map[string]any) error {
	dataPath, _, _ := kvPaths(path)
	return c.do(ctx, http.MethodPost, dataPath, map[string]any{"data": data, "options": map[string]any{"cas": 0}}, nil)
}

// OpenBao's limits on the custom metadata of one KV entry.
const (
	maxCustomMetadataKeys        = 64
	maxCustomMetadataKeyLength   = 128
	maxCustomMetadataValueLength = 512
)

// SetKVCustomMetadata sets the custom metadata of a KV entry. Metadata
// beyond OpenBao's limits is an error before any request; it names the
// entry, the key and the limit, never a value.
func (c *Client) SetKVCustomMetadata(ctx context.Context, path string, custom map[string]string) error {
	if len(custom) > maxCustomMetadataKeys {
		return fmt.Errorf("custom metadata of %s: %d keys, OpenBao accepts %d", path, len(custom), maxCustomMetadataKeys)
	}
	keys := make([]string, 0, len(custom))
	for k := range custom {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(k) > maxCustomMetadataKeyLength {
			return fmt.Errorf("custom metadata of %s: a key of %d bytes, OpenBao accepts %d", path, len(k), maxCustomMetadataKeyLength)
		}
		if len(custom[k]) > maxCustomMetadataValueLength {
			return fmt.Errorf("custom metadata of %s: the value of %s has %d bytes, OpenBao accepts %d", path, k, len(custom[k]), maxCustomMetadataValueLength)
		}
	}
	_, metaPath, _ := kvPaths(path)
	return c.do(ctx, http.MethodPost, metaPath, map[string]any{"custom_metadata": custom}, nil)
}

// DestroyKV destroys every version of a KV entry and deletes its metadata.
func (c *Client) DestroyKV(ctx context.Context, path string) error {
	_, metaPath, destroyPath := kvPaths(path)
	var r struct {
		Data struct {
			Versions map[string]any `json:"versions"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, metaPath, nil, &r); err != nil {
		if IsNotFound(err) {
			return nil
		}
		return err
	}
	var versions []int
	for k := range r.Data.Versions {
		var n int
		if _, err := fmt.Sscanf(k, "%d", &n); err == nil {
			versions = append(versions, n)
		}
	}
	if len(versions) > 0 {
		if err := c.do(ctx, http.MethodPost, destroyPath, map[string]any{"versions": versions}, nil); err != nil {
			return err
		}
	}
	return c.do(ctx, http.MethodDelete, metaPath, nil, nil)
}

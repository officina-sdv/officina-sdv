// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// HTTPAPI uses a projected, rotating service-account token and a CA-verified client.
// Responses and token reads are bounded; redirects and unrelated API paths are refused.
type HTTPAPI struct {
	BaseURL   string
	Client    *http.Client
	TokenFile string
}

func (a *HTTPAPI) Get(ctx context.Context, path string) ([]byte, error) {
	return a.request(ctx, http.MethodGet, path, nil)
}
func (a *HTTPAPI) Patch(ctx context.Context, path string, data []byte) error {
	_, err := a.request(ctx, http.MethodPatch, path, data)
	return err
}
func (a *HTTPAPI) request(ctx context.Context, method, path string, data []byte) ([]byte, error) {
	allowed := path == ClusterPath || path == DeploymentsPath
	if name, ok := strings.CutPrefix(path, StorePath("")); ok && storeName.MatchString(name) {
		allowed = true
	}
	if !allowed || method == http.MethodPatch && path != ClusterPath || len(data) > MaxReceiptBytes+4096 {
		return nil, errors.New("observer API operation refused")
	}
	u, err := url.Parse(a.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || a.Client == nil {
		return nil, errors.New("invalid observer API configuration")
	}
	token, err := ReadFileBounded(a.TokenFile, 8192)
	if err != nil {
		return nil, errors.New("observer token unavailable")
	}
	jwt := strings.TrimSpace(string(token))
	if jwt == "" || strings.ContainsAny(jwt, "\r\n") {
		return nil, errors.New("invalid observer token")
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(a.BaseURL, "/")+path, bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("invalid observer request")
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPatch {
		req.Header.Set("Content-Type", "application/json-patch+json")
	}
	client := *a.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Timeout = time.Duration(SampleDeadlineSeconds) * time.Second
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("observer API transport failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("observer API refused operation")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxOutputBytes+1))
	if err != nil || len(body) > MaxOutputBytes {
		return nil, errors.New("observer API response exceeds bounds")
	}
	return body, nil
}

// ReadFileBounded supports projected files without reading unbounded input into memory.
func ReadFileBounded(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("mounted file unavailable")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(b) > limit {
		return nil, errors.New("mounted file exceeds bounds")
	}
	return b, nil
}

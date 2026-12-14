// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package rgw is a minimal client of the S3, IAM and admin APIs of the lab's
// S3 store (Ceph RGW), signed with the administration user's key. It
// implements storage.RGW.
package rgw

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// Client reaches one RGW endpoint.
type Client struct {
	// Endpoint is the RGW base URL, for example http://rook-ceph-rgw-officina.rook-ceph.svc.
	Endpoint  string
	AccessKey string
	SecretKey string
	// Region is the signing region; RGW accepts any, "us-east-1" by default.
	Region string
	HTTP   *http.Client
	Now    func() time.Time
}

var _ storage.RGW = (*Client)(nil)

// APIError is an error response of RGW. It carries the operation, the status
// and RGW's error code, never a request body or a key.
type APIError struct {
	Op     string
	Status int
	Code   string
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("rgw %s: %d %s", e.Op, e.Status, http.StatusText(e.Status))
	}
	return fmt.Sprintf("rgw %s: %d %s", e.Op, e.Status, e.Code)
}

func isNotFound(err error) bool {
	var a *APIError
	return errors.As(err, &a) && a.Status == http.StatusNotFound
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// do sends one signed request and returns the response body.
func (c *Client) do(ctx context.Context, op, method, path string, q url.Values, hdr http.Header, body []byte, service string) ([]byte, error) {
	u, err := url.Parse(strings.TrimSuffix(c.Endpoint, "/") + path)
	if err != nil {
		return nil, err
	}
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	region := c.Region
	if region == "" {
		region = "us-east-1"
	}
	sign(req, body, c.AccessKey, c.SecretKey, region, service, c.now())
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rgw %s: %w", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("rgw %s: %w", op, err)
	}
	if resp.StatusCode >= 300 {
		return nil, &APIError{Op: op, Status: resp.StatusCode, Code: errorCode(data)}
	}
	return data, nil
}

// errorCode returns the error code of an S3 XML, an IAM XML or an admin JSON
// error body.
func errorCode(data []byte) string {
	var x struct {
		Code  string `xml:"Code"`
		Error struct {
			Code string `xml:"Code"`
		} `xml:"Error"`
	}
	if xml.Unmarshal(data, &x) == nil {
		if x.Code != "" {
			return x.Code
		}
		if x.Error.Code != "" {
			return x.Error.Code
		}
	}
	var j struct {
		Code string `json:"Code"`
	}
	if json.Unmarshal(data, &j) == nil {
		return j.Code
	}
	return ""
}

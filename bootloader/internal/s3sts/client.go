// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package s3sts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // Content-MD5 is required by object-lock writes, not used for security
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Client is a small path-style S3 client signed with Signature Version 4,
// using credentials from a CredentialSource.
type Client struct {
	Endpoint    string
	Region      string
	Credentials CredentialSource
	HTTPClient  *http.Client
	Now         func() time.Time
}

// Error is a refused or failed S3 request.
type Error struct {
	Op     string
	Status int
	Code   string
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s: status %d %s", e.Op, e.Status, e.Code)
	}
	return fmt.Sprintf("%s: status %d", e.Op, e.Status)
}

// Unwrap makes a 5xx answer an ErrUnavailable.
func (e *Error) Unwrap() error {
	if e.Status >= 500 {
		return ErrUnavailable
	}
	return nil
}

// Response is a successful S3 answer.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// ContentMD5 returns the Content-MD5 header value of a body.
func ContentMD5(body []byte) string {
	sum := md5.Sum(body) //nolint:gosec // protocol checksum
	return base64.StdEncoding.EncodeToString(sum[:])
}

// LockHeaders returns the per-object COMPLIANCE retention headers.
func LockHeaders(until time.Time) http.Header {
	return http.Header{
		"X-Amz-Object-Lock-Mode":              {"COMPLIANCE"},
		"X-Amz-Object-Lock-Retain-Until-Date": {until.UTC().Format(time.RFC3339)},
	}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Do sends one signed request. Transport errors and 5xx answers wrap
// ErrUnavailable.
func (c *Client) Do(ctx context.Context, method, bucket, key string, query url.Values, header http.Header, body []byte) (*Response, error) {
	op := method + " " + bucket + "/" + key
	creds, err := c.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: credentials: %w: %w", op, ErrUnavailable, err)
	}
	u := strings.TrimSuffix(c.Endpoint, "/") + "/" + bucket
	if key != "" {
		u += "/" + uriEncode(key, false)
	}
	if q := canonicalQuery(query); q != "" {
		u += "?" + q
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[http.CanonicalHeaderKey(k)] = v
	}
	t := c.now().UTC()
	sum := sha256.Sum256(body)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	req.Header.Set("X-Amz-Date", t.Format("20060102T150405Z"))
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}
	region := c.Region
	if region == "" {
		region = "us-east-1"
	}
	req.Header.Set("Authorization", authorization(req, query, creds, region, t))
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %w", op, ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode/100 != 2 {
		return nil, &Error{Op: op, Status: resp.StatusCode, Code: errorCode(data)}
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: data}, nil
}

// PutObject writes an object with Content-MD5 and the given extra headers,
// and returns its version ID.
func (c *Client) PutObject(ctx context.Context, bucket, key string, body []byte, header http.Header) (string, error) {
	h := http.Header{}
	for k, v := range header {
		h[http.CanonicalHeaderKey(k)] = v
	}
	h.Set("Content-Md5", ContentMD5(body))
	r, err := c.Do(ctx, http.MethodPut, bucket, key, nil, h, body)
	if err != nil {
		return "", err
	}
	return r.Header.Get("X-Amz-Version-Id"), nil
}

// List returns the keys under a prefix.
func (c *Client) List(ctx context.Context, bucket, prefix string) ([]string, error) {
	var out []string
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		r, err := c.Do(ctx, http.MethodGet, bucket, "", q, nil, nil)
		if err != nil {
			return nil, err
		}
		var res struct {
			Contents []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(r.Body, &res); err != nil {
			return nil, fmt.Errorf("list %s/%s: %w", bucket, prefix, err)
		}
		for _, o := range res.Contents {
			out = append(out, o.Key)
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			break
		}
		token = res.NextContinuationToken
	}
	sort.Strings(out)
	return out, nil
}

// GetObject reads an object.
func (c *Client) GetObject(ctx context.Context, bucket, key string) ([]byte, error) {
	r, err := c.Do(ctx, http.MethodGet, bucket, key, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return r.Body, nil
}

func uriEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, uriEncode(k, true)+"="+uriEncode(v, true))
		}
	}
	return strings.Join(parts, "&")
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

// authorization computes the Signature Version 4 header over the host, the
// conditional headers, Content-MD5, Content-Type and every x-amz-* header.
// The object gateway rejects a signature that leaves a present Content-Type
// or x-amz-* header unsigned.
func authorization(req *http.Request, query url.Values, creds Credentials, region string, t time.Time) string {
	headers := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-") || lk == "if-none-match" || lk == "if-match" || lk == "content-md5" || lk == "content-type" {
			headers[lk] = strings.TrimSpace(strings.Join(v, ","))
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canon strings.Builder
	for _, k := range names {
		canon.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{
		req.Method, req.URL.EscapedPath(), canonicalQuery(query), canon.String(), signed, req.Header.Get("X-Amz-Content-Sha256"),
	}, "\n")
	date := t.Format("20060102")
	scope := date + "/" + region + "/s3/aws4_request"
	h := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + t.Format("20060102T150405Z") + "\n" + scope + "\n" + hex.EncodeToString(h[:])
	k := hmacSHA256([]byte("AWS4"+creds.SecretAccessKey), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	return "AWS4-HMAC-SHA256 Credential=" + creds.AccessKeyID + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + hex.EncodeToString(hmacSHA256(k, toSign))
}

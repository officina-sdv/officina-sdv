// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // Content-MD5 is required by object-lock writes, not used for security
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// STSAudience is the audience of the projected tokens the object store's STS
// accepts.
const STSAudience = "sts.rgw.officina"

// MaxSTSDuration is the longest credential lifetime a role may request.
const MaxSTSDuration = time.Hour

// ProbeRole is the role of the write-once checks. It may delete and
// overwrite in the write-once buckets, so that a refusal can only come from
// object lock.
const ProbeRole = "worm-probe"

// ProbeSession is the longest credential lifetime requested for ProbeRole.
// The object store accepts no role maximum under one hour, so the short
// session is set here, in the request that assumes the role.
const ProbeSession = 15 * time.Minute

// maxLifetime is the longest credential lifetime that may be requested for
// a role.
func maxLifetime(role string) time.Duration {
	if role == ProbeRole {
		return ProbeSession
	}
	return MaxSTSDuration
}

// Credentials are temporary object store credentials.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

// STSRequest is the non-secret part of an AssumeRoleWithWebIdentity request.
type STSRequest struct {
	RoleARN         string `json:"roleArn"`
	RoleSessionName string `json:"roleSessionName"`
	DurationSeconds int    `json:"durationSeconds"`
}

// NewSTSRequest returns the request parameters sent for a role and lifetime.
func NewSTSRequest(role string, d time.Duration) STSRequest {
	return STSRequest{RoleARN: "arn:aws:iam:::role/" + role, RoleSessionName: "officina-smoke", DurationSeconds: int(d.Seconds())}
}

// AssumeRoleWithWebIdentity exchanges a token for credentials of a role.
// The token is sent only in the request body and never appears in errors.
func AssumeRoleWithWebIdentity(ctx context.Context, client *http.Client, endpoint, role, token string, d time.Duration) (Credentials, error) {
	if limit := maxLifetime(role); d <= 0 || d > limit {
		return Credentials{}, fmt.Errorf("requested credential lifetime %s of role %s is not within (0, %s]", d, role, limit)
	}
	r := NewSTSRequest(role, d)
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {r.RoleARN},
		"RoleSessionName":  {r.RoleSessionName},
		"WebIdentityToken": {token},
		"DurationSeconds":  {strconv.Itoa(r.DurationSeconds)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return Credentials{}, checks.Unreachable("security token service", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		e := refusal(body, token)
		e.Status, e.Op = resp.StatusCode, "assume role "+role
		return Credentials{}, e
	}
	var out struct {
		Result struct {
			Credentials struct {
				AccessKeyID     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
				Expiration      string `xml:"Expiration"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleWithWebIdentityResult"`
	}
	if err := xml.Unmarshal(body, &out); err != nil {
		return Credentials{}, fmt.Errorf("assume role %s: invalid response", role)
	}
	c := out.Result.Credentials
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return Credentials{}, fmt.Errorf("assume role %s: no credentials in the response", role)
	}
	exp, _ := time.Parse(time.RFC3339, c.Expiration)
	return Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken, Expiration: exp}, nil
}

// S3Error is a refused object store request. Message and RequestID are set
// for a refusal of the security token service: the message without any
// token, and the ID that finds the request in the gateway's log.
type S3Error struct {
	Status    int
	Code      string
	Op        string
	Message   string
	RequestID string
}

func (e *S3Error) Error() string {
	s := fmt.Sprintf("%s: %d %s", e.Op, e.Status, e.Code)
	if e.Message != "" {
		s += " (" + e.Message + ")"
	}
	if e.RequestID != "" {
		s += " [request " + e.RequestID + "]"
	}
	return s
}

// jwtLike matches a JSON web token, or one of its segments, in a message:
// each segment is base64url of a JSON object and starts with "eyJ". Host
// names and other dotted words of the message are kept.
var jwtLike = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}(\.[A-Za-z0-9_-]+){0,2}`)

// maxMessage bounds a kept refusal message.
const maxMessage = 300

// refusal reads a refusal of the security token service: its code, its
// message with the token and anything shaped like a token removed, on one
// line and bounded, and its request ID.
func refusal(body []byte, token string) *S3Error {
	var r struct {
		Error struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		} `xml:"Error"`
		RequestID string `xml:"RequestId"`
	}
	_ = xml.Unmarshal(body, &r)
	msg := r.Error.Message
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "<token>")
	}
	msg = jwtLike.ReplaceAllString(msg, "<token>")
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > maxMessage {
		msg = msg[:maxMessage]
	}
	code := r.Error.Code
	if code == "" {
		code = errorCode(body)
	}
	return &S3Error{Code: code, Message: msg, RequestID: strings.TrimSpace(r.RequestID)}
}

// Refused reports whether err is a refusal by the object store (as opposed
// to a transport failure), and returns it.
func Refused(err error) (*S3Error, bool) {
	var e *S3Error
	ok := errors.As(err, &e)
	return e, ok
}

// errorCode returns the error code of a refusal: <Error><Code> of S3, or
// <ErrorResponse><Error><Code> of the security token service. The message,
// which may echo request values, is not kept.
func errorCode(body []byte) string {
	var e struct {
		Code  string `xml:"Code"`
		Error struct {
			Code string `xml:"Code"`
		} `xml:"Error"`
	}
	_ = xml.Unmarshal(body, &e)
	if e.Error.Code != "" {
		return e.Error.Code
	}
	return e.Code
}

// S3 is a minimal path-style S3 client signed with AWS Signature Version 4.
type S3 struct {
	Endpoint string
	Region   string
	Creds    Credentials
	HTTP     *http.Client
	// Now returns the signing time; time.Now when nil.
	Now func() time.Time
}

// S3Response is a completed request.
type S3Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Do sends one signed request. A response with a status other than 2xx is
// returned as an *S3Error; a transport failure as an unreachable target.
func (c *S3) Do(ctx context.Context, method, bucket, key string, query url.Values, header http.Header, body []byte) (*S3Response, error) {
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
		req.Header[k] = v
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	t := now().UTC()
	sum := sha256.Sum256(body)
	req.Header.Set("x-amz-content-sha256", hex.EncodeToString(sum[:]))
	req.Header.Set("X-Amz-Date", t.Format("20060102T150405Z"))
	if c.Creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.Creds.SessionToken)
	}
	region := c.Region
	if region == "" {
		region = "us-east-1"
	}
	req.Header.Set("Authorization", authorization(req, query, c.Creds, region, t))
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, checks.Unreachable("object store", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	r := &S3Response{Status: resp.StatusCode, Header: resp.Header, Body: data}
	if resp.StatusCode/100 != 2 {
		return r, &S3Error{Status: resp.StatusCode, Code: errorCode(data), Op: method + " " + bucket + "/" + key}
	}
	return r, nil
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

// authorization computes the Signature Version 4 header. It signs the host,
// the conditional headers, Content-MD5 and every x-amz-* header.
func authorization(req *http.Request, query url.Values, creds Credentials, region string, t time.Time) string {
	headers := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-") || lk == "if-none-match" || lk == "if-match" || lk == "content-md5" {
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
		req.Method, req.URL.EscapedPath(), canonicalQuery(query), canon.String(), signed, req.Header.Get("x-amz-content-sha256"),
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

// Version is one entry of a versioned listing.
type Version struct {
	Key          string
	VersionID    string
	LastModified time.Time
	IsLatest     bool
	DeleteMarker bool
}

// ListVersions lists every version and delete marker under a prefix.
func (c *S3) ListVersions(ctx context.Context, bucket, prefix string) ([]Version, error) {
	var out []Version
	q := url.Values{"versions": {""}, "prefix": {prefix}}
	for {
		r, err := c.Do(ctx, http.MethodGet, bucket, "", q, nil, nil)
		if err != nil {
			return nil, err
		}
		var l struct {
			IsTruncated         bool   `xml:"IsTruncated"`
			NextKeyMarker       string `xml:"NextKeyMarker"`
			NextVersionIDMarker string `xml:"NextVersionIdMarker"`
			Versions            []struct {
				Key          string `xml:"Key"`
				VersionID    string `xml:"VersionId"`
				IsLatest     bool   `xml:"IsLatest"`
				LastModified string `xml:"LastModified"`
			} `xml:"Version"`
			Markers []struct {
				Key          string `xml:"Key"`
				VersionID    string `xml:"VersionId"`
				IsLatest     bool   `xml:"IsLatest"`
				LastModified string `xml:"LastModified"`
			} `xml:"DeleteMarker"`
		}
		if err := xml.Unmarshal(r.Body, &l); err != nil {
			return nil, fmt.Errorf("list versions of %s: %w", bucket, err)
		}
		for _, v := range l.Versions {
			t, _ := time.Parse(time.RFC3339, v.LastModified)
			out = append(out, Version{Key: v.Key, VersionID: v.VersionID, IsLatest: v.IsLatest, LastModified: t})
		}
		for _, m := range l.Markers {
			t, _ := time.Parse(time.RFC3339, m.LastModified)
			out = append(out, Version{Key: m.Key, VersionID: m.VersionID, IsLatest: m.IsLatest, LastModified: t, DeleteMarker: true})
		}
		if !l.IsTruncated {
			return out, nil
		}
		q = url.Values{"versions": {""}, "prefix": {prefix}, "key-marker": {l.NextKeyMarker}, "version-id-marker": {l.NextVersionIDMarker}}
	}
}

// BucketVersioning returns the versioning status of a bucket.
func (c *S3) BucketVersioning(ctx context.Context, bucket string) (string, error) {
	r, err := c.Do(ctx, http.MethodGet, bucket, "", url.Values{"versioning": {""}}, nil, nil)
	if err != nil {
		return "", err
	}
	var v struct {
		Status string `xml:"Status"`
	}
	if err := xml.Unmarshal(r.Body, &v); err != nil {
		return "", err
	}
	return v.Status, nil
}

// ObjectLock is a bucket's object-lock configuration.
type ObjectLock struct {
	Enabled string
	Mode    string
	Days    int
}

// ObjectLockConfiguration returns a bucket's object-lock configuration.
func (c *S3) ObjectLockConfiguration(ctx context.Context, bucket string) (ObjectLock, error) {
	r, err := c.Do(ctx, http.MethodGet, bucket, "", url.Values{"object-lock": {""}}, nil, nil)
	if err != nil {
		return ObjectLock{}, err
	}
	var v struct {
		Enabled string `xml:"ObjectLockEnabled"`
		Rule    struct {
			Default struct {
				Mode  string `xml:"Mode"`
				Days  int    `xml:"Days"`
				Years int    `xml:"Years"`
			} `xml:"DefaultRetention"`
		} `xml:"Rule"`
	}
	if err := xml.Unmarshal(r.Body, &v); err != nil {
		return ObjectLock{}, err
	}
	days := v.Rule.Default.Days
	if days == 0 && v.Rule.Default.Years > 0 {
		days = v.Rule.Default.Years * 365
	}
	return ObjectLock{Enabled: v.Enabled, Mode: v.Rule.Default.Mode, Days: days}, nil
}

// ObjectState is what a version reads back as.
type ObjectState struct {
	ETag        string
	Checksum    string
	RetainUntil string
	LockMode    string
	Body        []byte
}

// Get reads one version (the current one when versionID is empty).
func (c *S3) Get(ctx context.Context, bucket, key, versionID string) (ObjectState, error) {
	q := url.Values{}
	if versionID != "" {
		q.Set("versionId", versionID)
	}
	h := http.Header{}
	h.Set("x-amz-checksum-mode", "ENABLED")
	r, err := c.Do(ctx, http.MethodGet, bucket, key, q, h, nil)
	if err != nil {
		return ObjectState{}, err
	}
	return ObjectState{
		ETag:        r.Header.Get("ETag"),
		Checksum:    r.Header.Get("x-amz-checksum-sha256"),
		RetainUntil: r.Header.Get("x-amz-object-lock-retain-until-date"),
		LockMode:    r.Header.Get("x-amz-object-lock-mode"),
		Body:        r.Body,
	}, nil
}

// Put writes an object with a SHA-256 checksum and Content-MD5 and returns
// its version ID.
func (c *S3) Put(ctx context.Context, bucket, key string, body []byte, header http.Header) (string, error) {
	h := http.Header{}
	for k, v := range header {
		h[k] = v
	}
	sum := sha256.Sum256(body)
	h.Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(sum[:]))
	m := md5.Sum(body) //nolint:gosec // required header, not a security use
	h.Set("Content-MD5", base64.StdEncoding.EncodeToString(m[:]))
	r, err := c.Do(ctx, http.MethodPut, bucket, key, nil, h, body)
	if err != nil {
		return "", err
	}
	return r.Header.Get("x-amz-version-id"), nil
}

// ContentMD5 returns the Content-MD5 header value of a body.
func ContentMD5(body []byte) string {
	m := md5.Sum(body) //nolint:gosec // required header, not a security use
	return base64.StdEncoding.EncodeToString(m[:])
}

// LockHeaders are the headers of a COMPLIANCE-locked write.
func LockHeaders(until time.Time) http.Header {
	h := http.Header{}
	h.Set("x-amz-object-lock-mode", "COMPLIANCE")
	h.Set("x-amz-object-lock-retain-until-date", until.UTC().Format(time.RFC3339))
	return h
}

// Delete deletes a key (adding a delete marker) or, with a version ID, one
// version. bypass adds the governance-bypass header. It returns the version
// ID of the created delete marker, if any.
func (c *S3) Delete(ctx context.Context, bucket, key, versionID string, bypass bool) (string, error) {
	q := url.Values{}
	if versionID != "" {
		q.Set("versionId", versionID)
	}
	h := http.Header{}
	if bypass {
		h.Set("x-amz-bypass-governance-retention", "true")
	}
	r, err := c.Do(ctx, http.MethodDelete, bucket, key, q, h, nil)
	if err != nil {
		return "", err
	}
	if r.Header.Get("x-amz-delete-marker") == "true" {
		return r.Header.Get("x-amz-version-id"), nil
	}
	return "", nil
}

// PutRetention sets the retention of one version.
func (c *S3) PutRetention(ctx context.Context, bucket, key, versionID, mode string, until time.Time) error {
	body := []byte(`<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>` + mode +
		`</Mode><RetainUntilDate>` + until.UTC().Format(time.RFC3339) + `</RetainUntilDate></Retention>`)
	q := url.Values{"retention": {""}}
	if versionID != "" {
		q.Set("versionId", versionID)
	}
	h := http.Header{}
	m := md5.Sum(body) //nolint:gosec // required header, not a security use
	h.Set("Content-MD5", base64.StdEncoding.EncodeToString(m[:]))
	_, err := c.Do(ctx, http.MethodPut, bucket, key, q, h, body)
	return err
}

// ListKeys lists the current keys under a prefix.
func (c *S3) ListKeys(ctx context.Context, bucket, prefix string) ([]string, error) {
	var out []string
	q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
	for {
		r, err := c.Do(ctx, http.MethodGet, bucket, "", q, nil, nil)
		if err != nil {
			return nil, err
		}
		var l struct {
			IsTruncated bool   `xml:"IsTruncated"`
			Next        string `xml:"NextContinuationToken"`
			Contents    []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
		}
		if err := xml.Unmarshal(r.Body, &l); err != nil {
			return nil, err
		}
		for _, o := range l.Contents {
			out = append(out, o.Key)
		}
		if !l.IsTruncated {
			return out, nil
		}
		q = url.Values{"list-type": {"2"}, "prefix": {prefix}, "continuation-token": {l.Next}}
	}
}

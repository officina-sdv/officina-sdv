// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package fakes3_test

import (
	"bytes"
	"crypto/md5" //nolint:gosec // Content-MD5 is part of the S3 protocol
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/testsupport/fakes3"
)

func do(t *testing.T, method, url string, body []byte, hdr map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestFakeStore(t *testing.T) {
	s := fakes3.New(t)
	s.CreateBucket("officina-evidence")
	url := s.URL + "/officina-evidence/records/lab1/2026/10/r1.json"
	until := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	sum := md5.Sum([]byte("rec")) //nolint:gosec // protocol checksum

	r := do(t, http.MethodPut, url, []byte("rec"), map[string]string{ //nolint:bodyclose // do closes it in t.Cleanup
		"If-None-Match":                       "*",
		"Content-MD5":                         base64.StdEncoding.EncodeToString(sum[:]),
		"X-Amz-Object-Lock-Mode":              "COMPLIANCE",
		"X-Amz-Object-Lock-Retain-Until-Date": until,
		"Authorization": "AWS4-HMAC-SHA256 Credential=AKID1/20261030/default/s3/aws4_request, " +
			"SignedHeaders=host;x-amz-object-lock-mode;x-amz-object-lock-retain-until-date, Signature=0",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("put: %d", r.StatusCode)
	}
	if r := do(t, http.MethodPut, url, []byte("x"), map[string]string{"If-None-Match": "*"}); r.StatusCode != http.StatusPreconditionFailed { //nolint:bodyclose // do closes it in t.Cleanup
		t.Errorf("overwrite with If-None-Match: %d", r.StatusCode)
	}
	if r := do(t, http.MethodPut, s.URL+"/officina-evidence/k", []byte("x"), map[string]string{"Content-MD5": "AAAA"}); r.StatusCode != http.StatusBadRequest { //nolint:bodyclose // do closes it in t.Cleanup
		t.Errorf("bad MD5: %d", r.StatusCode)
	}
	o := s.Latest("officina-evidence", "records/lab1/2026/10/r1.json")
	if o == nil || o.LockMode != "COMPLIANCE" || o.RetainUntil.IsZero() {
		t.Fatalf("object: %+v", o)
	}
	if r := do(t, http.MethodDelete, url+"?versionId="+o.VersionID, nil, nil); r.StatusCode != http.StatusForbidden { //nolint:bodyclose // do closes it in t.Cleanup
		t.Errorf("delete locked version: %d", r.StatusCode)
	}
	r = do(t, http.MethodGet, url, nil, nil) //nolint:bodyclose // do closes it in t.Cleanup
	if b, _ := io.ReadAll(r.Body); string(b) != "rec" {
		t.Errorf("get: %q", b)
	}
	r = do(t, http.MethodGet, s.URL+"/officina-evidence?list-type=2&prefix=records/", nil, nil) //nolint:bodyclose // do closes it in t.Cleanup
	if b, _ := io.ReadAll(r.Body); !strings.Contains(string(b), "records/lab1/2026/10/r1.json") {
		t.Errorf("list: %s", b)
	}
	if got := s.Keys("officina-evidence", ""); len(got) != 1 {
		t.Errorf("keys: %v", got)
	}
	if r := do(t, http.MethodDelete, s.URL+"/officina-evidence/k", nil, nil); r.StatusCode != http.StatusNoContent || s.Latest("officina-evidence", "k") != nil { //nolint:bodyclose // do closes it in t.Cleanup
		t.Errorf("delete marker: %d", r.StatusCode)
	}
	if r := do(t, http.MethodGet, s.URL+"/missing/k", nil, nil); r.StatusCode != http.StatusNotFound { //nolint:bodyclose // do closes it in t.Cleanup
		t.Errorf("missing bucket: %d", r.StatusCode)
	}
	if r := do(t, http.MethodPost, s.URL+"/officina-evidence/k", nil, nil); r.StatusCode != http.StatusNotImplemented { //nolint:bodyclose // do closes it in t.Cleanup
		t.Errorf("post: %d", r.StatusCode)
	}

	s.Policy = func(r fakes3.Request) error {
		if r.Method == http.MethodPut && r.Header.Get("X-Amz-Object-Lock-Mode") != "" {
			return errors.New("no PutObjectRetention")
		}
		return nil
	}
	if r := do(t, http.MethodPut, s.URL+"/officina-evidence/p", nil, map[string]string{"X-Amz-Object-Lock-Mode": "COMPLIANCE"}); r.StatusCode != http.StatusForbidden { //nolint:bodyclose // do closes it in t.Cleanup
		t.Errorf("policy: %d", r.StatusCode)
	}
	s.Policy = nil
	s.SetUnavailable(true)
	if r := do(t, http.MethodGet, url, nil, nil); r.StatusCode != http.StatusServiceUnavailable { //nolint:bodyclose // do closes it in t.Cleanup
		t.Errorf("unavailable: %d", r.StatusCode)
	}
	s.SetUnavailable(false)
	s.Put("officina-audit", "audit/x", []byte("e"))
	if s.Latest("officina-audit", "audit/x") == nil {
		t.Error("direct put")
	}

	reqs := s.Requests()
	if reqs[0].AccessKey != "AKID1" || reqs[0].Status != http.StatusOK {
		t.Errorf("first request: %+v", reqs[0])
	}
	if len(s.Writes()) == 0 {
		t.Error("no writes recorded")
	}
}

// The object gateway rejects a signature that leaves the host, a present
// Content-Type or a present x-amz-* header out of SignedHeaders.
func TestSignedRequestMustSignHostContentTypeAndAmzHeaders(t *testing.T) {
	s := fakes3.New(t)
	s.CreateBucket("officina-evidence")
	auth := func(signed string) string {
		return "AWS4-HMAC-SHA256 Credential=AK/20261126/us-east-1/s3/aws4_request, SignedHeaders=" + signed + ", Signature=0"
	}
	for _, c := range []struct {
		name string
		hdr  map[string]string
		want int
	}{
		{"all required headers signed", map[string]string{
			"Content-Type": "application/json", "X-Amz-Date": "20261126T000000Z",
			"Authorization": auth("content-type;host;x-amz-date")}, http.StatusOK},
		{"content-type supplied but not signed", map[string]string{
			"Content-Type": "application/json", "X-Amz-Date": "20261126T000000Z",
			"Authorization": auth("host;x-amz-date")}, http.StatusForbidden},
		{"x-amz header not signed", map[string]string{
			"X-Amz-Date": "20261126T000000Z", "X-Amz-Object-Lock-Mode": "COMPLIANCE",
			"Authorization": auth("host;x-amz-date")}, http.StatusForbidden},
		{"host not signed", map[string]string{
			"X-Amz-Date": "20261126T000000Z", "Authorization": auth("x-amz-date")}, http.StatusForbidden},
		{"no content-type, nothing else to sign", map[string]string{
			"X-Amz-Date": "20261126T000000Z", "Authorization": auth("host;x-amz-date")}, http.StatusOK},
	} {
		r := do(t, http.MethodPut, s.URL+"/officina-evidence/"+strings.ReplaceAll(c.name, " ", "-"), []byte("x"), c.hdr) //nolint:bodyclose // do closes it in t.Cleanup
		if r.StatusCode != c.want {
			t.Errorf("%s: status %d, want %d", c.name, r.StatusCode, c.want)
		}
	}
	if got := s.Requests()[1]; got.Status != http.StatusForbidden || s.Latest("officina-evidence", "content-type-supplied-but-not-signed") != nil {
		t.Errorf("rejected request stored or not recorded: %+v", got.Status)
	}
}

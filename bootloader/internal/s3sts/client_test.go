// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package s3sts_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/testsupport/fakes3"
)

type staticCreds struct{ err error }

func (s staticCreds) Retrieve(context.Context) (s3sts.Credentials, error) {
	return s3sts.Credentials{AccessKeyID: "AK", SecretAccessKey: "SK", SessionToken: "ST", Expiration: time.Now().Add(time.Hour)}, s.err
}

func TestClientPutGetList(t *testing.T) {
	s := fakes3.New(t)
	s.CreateBucket("b")
	c := &s3sts.Client{Endpoint: s.URL, Credentials: staticCreds{}, HTTPClient: s.Client()}
	ctx := context.Background()
	until := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	h := s3sts.LockHeaders(until)
	h.Set("If-None-Match", "*")
	v, err := c.PutObject(ctx, "b", "a/one.json", []byte(`{"a":1}`), h)
	if err != nil || v == "" {
		t.Fatalf("put: %q %v", v, err)
	}
	o := s.Latest("b", "a/one.json")
	if o.LockMode != "COMPLIANCE" || !o.RetainUntil.Equal(until) || s.Writes()[0].AccessKey != "AK" {
		t.Errorf("stored %+v", o)
	}
	if s.Writes()[0].Header.Get("X-Amz-Security-Token") != "ST" || s.Writes()[0].Header.Get("Content-Md5") == "" {
		t.Error("session token or Content-MD5 missing")
	}
	var se *s3sts.Error
	if _, err := c.PutObject(ctx, "b", "a/one.json", []byte("x"), h); !errors.As(err, &se) || se.Status != 412 {
		t.Errorf("overwrite: %v", err)
	}
	body, err := c.GetObject(ctx, "b", "a/one.json")
	if err != nil || string(body) != `{"a":1}` {
		t.Errorf("get %q %v", body, err)
	}
	s.Put("b", "a/two.json", []byte("2"))
	s.Put("b", "z.json", []byte("z"))
	keys, err := c.List(ctx, "b", "a/")
	if err != nil || !slices.Equal(keys, []string{"a/one.json", "a/two.json"}) {
		t.Errorf("list %v %v", keys, err)
	}
	s.SetUnavailable(true)
	if _, err := c.GetObject(ctx, "b", "a/one.json"); !errors.Is(err, s3sts.ErrUnavailable) {
		t.Errorf("unavailable store: %v", err)
	}
	s.SetUnavailable(false)
	c.Credentials = staticCreds{err: errors.New("no token")}
	if _, err := c.GetObject(ctx, "b", "a/one.json"); !errors.Is(err, s3sts.ErrUnavailable) {
		t.Errorf("credential failure: %v", err)
	}
	if _, err := (&s3sts.Client{Endpoint: s.URL, Credentials: staticCreds{}, HTTPClient: s.Client()}).GetObject(ctx, "missing", "k"); errors.Is(err, s3sts.ErrUnavailable) || !errors.As(err, &se) {
		t.Errorf("missing bucket: %v", err)
	}
}

// A PUT with a Content-Type is stored only when the signature covers it,
// as the object gateway requires.
func TestPutWithContentTypeSignsIt(t *testing.T) {
	s := fakes3.New(t)
	s.CreateBucket("b")
	c := &s3sts.Client{Endpoint: s.URL, Credentials: staticCreds{}, HTTPClient: s.Client()}
	h := s3sts.LockHeaders(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	h.Set("If-None-Match", "*")
	h.Set("Content-Type", "application/json")
	if _, err := c.PutObject(context.Background(), "b", "r.json", []byte(`{}`), h); err != nil {
		t.Fatalf("put with Content-Type: %v", err)
	}
	if auth := s.Writes()[0].Header.Get("Authorization"); !strings.Contains(auth, "SignedHeaders=content-md5;content-type;host;if-none-match;") {
		t.Errorf("Content-Type not signed: %s", auth)
	}
}

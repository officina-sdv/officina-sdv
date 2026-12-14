// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package s3sts_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
)

const operatorToken = "eyJhbGciOiJSUzI1NiJ9.operator-access-token.signature"

// A provider whose web identity is the operator's access token sends no
// TokenRequest: the token itself is exchanged at the STS endpoint.
func TestWebIdentityFromATokenFunction(t *testing.T) {
	now := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	sts := newSTS(t, func() time.Time { return now })
	calls := 0
	p, err := s3sts.New(s3sts.Config{
		Endpoint: sts.URL, RoleARN: roleARN,
		WebIdentity: func(context.Context) (string, error) { calls++; return operatorToken, nil },
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("a token function needs no Kubernetes client: %v", err)
	}
	c, err := p.Retrieve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.SecretAccessKey != secretKey || c.SessionToken != sessionTok {
		t.Errorf("credentials %v", c)
	}
	sts.mu.Lock()
	got := sts.calls
	sts.mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("STS calls %d", len(got))
	}
	for k, want := range map[string]string{"Action": "AssumeRoleWithWebIdentity", "RoleArn": roleARN, "WebIdentityToken": operatorToken, "DurationSeconds": "3600"} {
		if got[0][k] != want {
			t.Errorf("%s = %q, want %q", k, got[0][k], want)
		}
	}
	if _, err := p.Retrieve(context.Background()); err != nil || calls != 1 {
		t.Errorf("cached credentials not reused: %d token reads, %v", calls, err)
	}
}

// Without a token nothing is sent; a refusal never echoes the token.
func TestWebIdentityErrors(t *testing.T) {
	now := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	sts := newSTS(t, func() time.Time { return now })
	noToken := errors.New("no operator is signed in")
	p, err := s3sts.New(s3sts.Config{Endpoint: sts.URL, RoleARN: roleARN,
		WebIdentity: func(context.Context) (string, error) { return "", noToken }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Retrieve(context.Background()); !errors.Is(err, noToken) {
		t.Errorf("error %v, want the token error", err)
	}
	empty, _ := s3sts.New(s3sts.Config{Endpoint: sts.URL, RoleARN: roleARN,
		WebIdentity: func(context.Context) (string, error) { return "", nil }})
	if _, err := empty.Retrieve(context.Background()); err == nil {
		t.Error("an empty token was accepted")
	}
	sts.mu.Lock()
	n := len(sts.calls)
	sts.fail = true
	sts.mu.Unlock()
	if n != 0 {
		t.Errorf("%d STS calls without a token", n)
	}
	refused, _ := s3sts.New(s3sts.Config{Endpoint: sts.URL, RoleARN: roleARN,
		WebIdentity: func(context.Context) (string, error) { return operatorToken, nil }})
	_, err = refused.Retrieve(context.Background())
	if err == nil || strings.Contains(err.Error(), operatorToken) {
		t.Errorf("refusal %v: want an error without the token", err)
	}
	if _, err := s3sts.New(s3sts.Config{Endpoint: sts.URL, RoleARN: roleARN}); err == nil {
		t.Error("a provider with neither a token function nor a service account was accepted")
	}
}

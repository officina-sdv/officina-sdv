// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package s3sts_test

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
)

const (
	roleARN     = "arn:aws:iam:::role/evidence-writer"
	secretKey   = "sts-secret-access-key-9f8e7d"
	sessionTok  = "sts-session-token-1a2b3c"
	webIdentity = "eyJhbGciOiJSUzI1NiJ9.service-account-token.signature"
)

// tokenRequests records the TokenRequests sent to the fake Kubernetes API.
type tokenRequests struct {
	mu   sync.Mutex
	reqs []tokenRequest
}

type tokenRequest struct {
	namespace, name string
	spec            authv1.TokenRequestSpec
}

func fakeKube(t *testing.T, rec *tokenRequests) *fake.Clientset {
	t.Helper()
	cs := fake.NewClientset()
	cs.PrependReactor("create", "serviceaccounts", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := a.(k8stesting.CreateAction)
		if !ok || a.GetSubresource() != "token" {
			return false, nil, nil
		}
		tr, ok := ca.GetObject().(*authv1.TokenRequest)
		if !ok {
			return true, nil, fmt.Errorf("unexpected object %T", ca.GetObject())
		}
		name := tr.Name
		if impl, ok := a.(k8stesting.CreateActionImpl); ok && impl.Name != "" {
			name = impl.Name
		}
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, tokenRequest{namespace: a.GetNamespace(), name: name, spec: tr.Spec})
		rec.mu.Unlock()
		out := tr.DeepCopy()
		out.Status.Token = webIdentity
		return true, out, nil
	})
	return cs
}

// stsServer is a fake RGW STS endpoint for AssumeRoleWithWebIdentity.
type stsServer struct {
	*httptest.Server
	mu       sync.Mutex
	calls    []map[string]string
	lifetime time.Duration
	now      func() time.Time
	fail     bool
}

type assumeResponse struct {
	XMLName xml.Name `xml:"AssumeRoleWithWebIdentityResponse"`
	Result  struct {
		Credentials struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
			Expiration      string `xml:"Expiration"`
		} `xml:"Credentials"`
	} `xml:"AssumeRoleWithWebIdentityResult"`
}

func newSTS(t *testing.T, now func() time.Time) *stsServer {
	t.Helper()
	s := &stsServer{lifetime: time.Hour, now: now}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		call := map[string]string{"method": r.Method}
		for k := range r.Form {
			call[k] = r.Form.Get(k)
		}
		s.mu.Lock()
		s.calls = append(s.calls, call)
		n := len(s.calls)
		fail := s.fail
		s.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, "<ErrorResponse><Error><Code>AccessDenied</Code><Message>token %s refused</Message></Error></ErrorResponse>", call["WebIdentityToken"])
			return
		}
		var resp assumeResponse
		resp.Result.Credentials.AccessKeyID = "STSKEY" + strconv.Itoa(n)
		resp.Result.Credentials.SecretAccessKey = secretKey
		resp.Result.Credentials.SessionToken = sessionTok
		resp.Result.Credentials.Expiration = s.now().Add(s.lifetime).UTC().Format(time.RFC3339)
		w.Header().Set("Content-Type", "text/xml")
		_ = xml.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *stsServer) Calls() []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]string(nil), s.calls...)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func newProvider(t *testing.T, sts *stsServer, kube *fake.Clientset, clk *clock, d time.Duration) *s3sts.Provider {
	t.Helper()
	p, err := s3sts.New(s3sts.Config{
		Endpoint:       sts.URL,
		RoleARN:        roleARN,
		Namespace:      "officina-system",
		ServiceAccount: "officina-bootloader",
		Kube:           kube,
		Duration:       d,
		HTTPClient:     sts.Client(),
		Now:            clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTokenRequestAndAssumeRole(t *testing.T) {
	clk := &clock{t: time.Date(2026, 10, 30, 10, 0, 0, 0, time.UTC)}
	sts := newSTS(t, clk.Now)
	rec := &tokenRequests{}
	kube := fakeKube(t, rec)
	p := newProvider(t, sts, kube, clk, 0)

	creds, err := p.Retrieve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if creds.AccessKeyID != "STSKEY1" || creds.SecretAccessKey != secretKey || creds.SessionToken != sessionTok {
		t.Fatalf("credentials: %+v", creds)
	}
	if !creds.Expiration.Equal(clk.Now().Add(time.Hour)) {
		t.Errorf("expiration: %v", creds.Expiration)
	}

	if len(rec.reqs) != 1 {
		t.Fatalf("token requests: %d", len(rec.reqs))
	}
	tr := rec.reqs[0]
	if tr.namespace != "officina-system" || tr.name != "officina-bootloader" {
		t.Errorf("token for %s/%s, want officina-system/officina-bootloader", tr.namespace, tr.name)
	}
	if len(tr.spec.Audiences) != 1 || tr.spec.Audiences[0] != s3sts.Audience || s3sts.Audience != "sts.rgw.officina" {
		t.Errorf("audiences: %v", tr.spec.Audiences)
	}
	if tr.spec.ExpirationSeconds == nil || *tr.spec.ExpirationSeconds > 3600 {
		t.Errorf("token expiration: %v", tr.spec.ExpirationSeconds)
	}

	calls := sts.Calls()
	if len(calls) != 1 {
		t.Fatalf("STS calls: %d", len(calls))
	}
	c := calls[0]
	if c["method"] != http.MethodPost || c["Action"] != "AssumeRoleWithWebIdentity" ||
		c["RoleArn"] != roleARN || c["WebIdentityToken"] != webIdentity || c["RoleSessionName"] == "" {
		t.Errorf("STS call: %v", c)
	}
	d, err := strconv.Atoi(c["DurationSeconds"])
	if err != nil || d <= 0 || d > 3600 {
		t.Errorf("DurationSeconds: %q", c["DurationSeconds"])
	}
}

func TestDurationIsAtMostOneHour(t *testing.T) {
	if s3sts.MaxDuration != time.Hour {
		t.Fatalf("MaxDuration: %v", s3sts.MaxDuration)
	}
	for _, d := range []time.Duration{0, 15 * time.Minute, time.Hour, 2 * time.Hour, 24 * time.Hour} {
		clk := &clock{t: time.Date(2026, 10, 30, 10, 0, 0, 0, time.UTC)}
		sts := newSTS(t, clk.Now)
		rec := &tokenRequests{}
		p := newProvider(t, sts, fakeKube(t, rec), clk, d)
		if _, err := p.Retrieve(context.Background()); err != nil {
			t.Fatalf("%v: %v", d, err)
		}
		calls := sts.Calls()
		if len(calls) != 1 || len(rec.reqs) != 1 {
			t.Fatalf("requested %v: %d STS calls, %d token requests", d, len(calls), len(rec.reqs))
		}
		got, _ := strconv.Atoi(calls[0]["DurationSeconds"])
		if got > 3600 {
			t.Errorf("requested %v: DurationSeconds %d above 3600", d, got)
		}
		if d > 0 && d <= time.Hour && got != int(d.Seconds()) {
			t.Errorf("requested %v: DurationSeconds %d", d, got)
		}
		if e := rec.reqs[0].spec.ExpirationSeconds; e == nil || *e > 3600 {
			t.Errorf("requested %v: token expiration %v above 3600 s", d, e)
		}
	}
}

func TestCredentialsAreRefreshedBeforeTheyExpire(t *testing.T) {
	start := time.Date(2026, 10, 30, 10, 0, 0, 0, time.UTC)
	clk := &clock{t: start}
	sts := newSTS(t, clk.Now)
	sts.lifetime = 15 * time.Minute
	p := newProvider(t, sts, fakeKube(t, &tokenRequests{}), clk, 15*time.Minute)
	ctx := context.Background()

	first, err := p.Retrieve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s3sts.RefreshMargin <= 0 || s3sts.RefreshMargin >= 15*time.Minute {
		t.Fatalf("RefreshMargin: %v", s3sts.RefreshMargin)
	}

	// Well before the refresh margin: the cached credentials are returned.
	clk.Set(first.Expiration.Add(-s3sts.RefreshMargin - time.Second))
	again, err := p.Retrieve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.AccessKeyID != first.AccessKeyID || len(sts.Calls()) != 1 {
		t.Fatalf("credentials refreshed too early: %d STS calls", len(sts.Calls()))
	}

	// Inside the margin, still before expiry: new credentials.
	clk.Set(first.Expiration.Add(-s3sts.RefreshMargin + time.Second))
	fresh, err := p.Retrieve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.AccessKeyID == first.AccessKeyID || len(sts.Calls()) != 2 {
		t.Fatalf("credentials not refreshed before expiry: %d STS calls", len(sts.Calls()))
	}
	if !fresh.Expiration.After(first.Expiration) {
		t.Errorf("refreshed expiration %v not after %v", fresh.Expiration, first.Expiration)
	}
}

func TestErrorsNeverPrintTokens(t *testing.T) {
	clk := &clock{t: time.Date(2026, 10, 30, 10, 0, 0, 0, time.UTC)}
	sts := newSTS(t, clk.Now)
	sts.fail = true
	p := newProvider(t, sts, fakeKube(t, &tokenRequests{}), clk, 0)
	_, err := p.Retrieve(context.Background())
	if err == nil {
		t.Fatal("refused AssumeRoleWithWebIdentity accepted")
	}
	if strings.Contains(err.Error(), webIdentity) {
		t.Errorf("error prints the service-account token: %v", err)
	}
	if !strings.Contains(err.Error(), "AccessDenied") && !strings.Contains(err.Error(), "403") {
		t.Errorf("error does not name the refusal: %v", err)
	}

	// A failing TokenRequest is reported without any token either.
	kube := fake.NewClientset()
	kube.PrependReactor("create", "serviceaccounts", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, fmt.Errorf("serviceaccounts \"officina-bootloader\" is forbidden")
	})
	p = newProvider(t, newSTS(t, clk.Now), kube, clk, 0)
	if _, err := p.Retrieve(context.Background()); err == nil {
		t.Fatal("failed TokenRequest accepted")
	}

	// Formatting credentials never shows the secret key or the session token.
	sts.fail = false
	creds, err := newProvider(t, sts, fakeKube(t, &tokenRequests{}), clk, 0).Retrieve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{fmt.Sprint(creds), fmt.Sprintf("%+v", creds), fmt.Sprintf("%#v", creds)} {
		if strings.Contains(s, secretKey) || strings.Contains(s, sessionTok) {
			t.Errorf("formatted credentials show a secret: %s", s)
		}
	}
}

func TestProviderIsACredentialSource(t *testing.T) {
	var _ s3sts.CredentialSource = (*s3sts.Provider)(nil)
	if _, err := s3sts.New(s3sts.Config{}); err == nil {
		t.Error("empty configuration accepted")
	}
}

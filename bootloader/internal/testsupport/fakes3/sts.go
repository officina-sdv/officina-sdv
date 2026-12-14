// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package fakes3

import (
	"encoding/xml"
	"net/http"
	"net/url"
	"time"
)

// STSCall is one recorded AssumeRoleWithWebIdentity request.
type STSCall struct {
	RoleARN string
	Token   string
}

// STSCredentials are the credentials a test's STS function grants.
type STSCredentials struct {
	AccessKey, SecretKey, SessionToken string
	Expiration                         time.Time
}

// STSFunc answers an AssumeRoleWithWebIdentity request; an error answers
// 403 AccessDenied.
type STSFunc func(call STSCall) (STSCredentials, error)

// SetSTS makes the store answer AssumeRoleWithWebIdentity (a form POST to
// the endpoint's root) with f. STS requests are recorded apart from the S3
// requests.
func (s *Server) SetSTS(f STSFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sts = f
}

// STSCalls returns every recorded STS request in order.
func (s *Server) STSCalls() []STSCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]STSCall(nil), s.stsCalls...)
}

// serveSTS answers an STS request when one is configured; it reports
// whether the request was an STS request.
func (s *Server) serveSTS(w http.ResponseWriter, hr *http.Request, body []byte) bool {
	s.mu.Lock()
	f := s.sts
	s.mu.Unlock()
	if f == nil || hr.Method != http.MethodPost || hr.URL.Path != "/" {
		return false
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || form.Get("Action") != "AssumeRoleWithWebIdentity" {
		return false
	}
	call := STSCall{RoleARN: form.Get("RoleArn"), Token: form.Get("WebIdentityToken")}
	s.mu.Lock()
	s.stsCalls = append(s.stsCalls, call)
	s.mu.Unlock()
	c, err := f(call)
	if err != nil {
		fail(w, http.StatusForbidden, "AccessDenied")
		return true
	}
	if c.Expiration.IsZero() {
		c.Expiration = s.now().Add(time.Hour)
	}
	var resp struct {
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
	resp.Result.Credentials.AccessKeyID = c.AccessKey
	resp.Result.Credentials.SecretAccessKey = c.SecretKey
	resp.Result.Credentials.SessionToken = c.SessionToken
	resp.Result.Credentials.Expiration = c.Expiration.UTC().Format(time.RFC3339)
	w.Header().Set("Content-Type", "text/xml")
	_ = xml.NewEncoder(w).Encode(resp)
	return true
}

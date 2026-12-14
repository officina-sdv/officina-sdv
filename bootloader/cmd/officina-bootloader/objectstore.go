// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
)

// errNoOperatorToken means that the run has no signed-in operator, so it
// cannot reach the object store: a first install before the identity
// provider exists, or a run accepted with --unverified-identity.
var errNoOperatorToken = errors.New("no signed-in operator: the object store is reached only with the operator's identity-provider token")

// roleARN is the ARN of an object store role.
func roleARN(role string) string { return "arn:aws:iam:::role/" + role }

// operatorToken keeps the device sign-in session of the run, whose access
// token is the web identity of the object store roles, until the command
// ends.
type operatorToken struct {
	mu sync.Mutex
	s  *identity.Session
}

// keep holds the run's session; a session kept earlier is closed.
func (o *operatorToken) keep(s *identity.Session) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.s != nil && o.s != s {
		_ = o.s.Close()
	}
	o.s = s
}

// token returns a valid access token of the signed-in operator.
func (o *operatorToken) token(ctx context.Context) (string, error) {
	o.mu.Lock()
	s := o.s
	o.mu.Unlock()
	if s == nil {
		return "", errNoOperatorToken
	}
	return s.AccessToken(ctx)
}

// close removes the token from the run directory; the run has no object
// store access afterwards.
func (o *operatorToken) close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.s == nil {
		return nil
	}
	err := o.s.Close()
	o.s = nil
	return err
}

// objectStoreAccess obtains short-lived credentials of the object store
// roles with AssumeRoleWithWebIdentity, the web identity being the
// operator's access token; each role's credentials are cached for the run
// and renewed shortly before they expire.
type objectStoreAccess struct {
	endpoint string
	http     *http.Client
	token    func(context.Context) (string, error)
	now      func() time.Time

	mu        sync.Mutex
	providers map[string]*s3sts.Provider
}

func newObjectStoreAccess(endpoint string, hc *http.Client, token func(context.Context) (string, error), now func() time.Time) *objectStoreAccess {
	return &objectStoreAccess{endpoint: endpoint, http: hc, token: token, now: now, providers: map[string]*s3sts.Provider{}}
}

// wireObjectStore reaches the lab's object store at s3.<zone> through the
// lab CA, with the evidence-writer and export-reader credentials assumed
// from the operator's token; fields set by a test are kept.
func wireObjectStore(d *deps, zone, caFile string) {
	if d.s3Endpoint == "" {
		d.s3Endpoint = "https://s3." + zone
	}
	// The store's certificate chains to the lab CA, like every lab
	// endpoint. An unreadable lab CA was refused with the secret files; the
	// default client then fails at the first request.
	if d.s3HTTP == nil {
		if hc, err := labHTTPClient(caFile); err == nil {
			hc.Timeout = 60 * time.Second
			d.s3HTTP = hc
		}
	}
	if d.s3Credentials != nil && d.s3RoleCredentials != nil {
		return
	}
	hc, err := labHTTPClient(caFile)
	if err != nil {
		hc = nil
	}
	access := newObjectStoreAccess(d.s3Endpoint, hc, d.operatorToken.token, d.now)
	if d.s3Credentials == nil {
		d.s3Credentials = func(ctx context.Context) (s3Credentials, error) {
			return access.credentials(ctx, evidence.WriterRole)
		}
	}
	if d.s3RoleCredentials == nil {
		d.s3RoleCredentials = access.credentials
	}
}

// credentials returns credentials of a role.
func (a *objectStoreAccess) credentials(ctx context.Context, role string) (s3Credentials, error) {
	// Without a signed-in operator nothing is sent to the store.
	if _, err := a.token(ctx); err != nil {
		return s3Credentials{}, err
	}
	a.mu.Lock()
	p, ok := a.providers[role]
	if !ok {
		var err error
		p, err = s3sts.New(s3sts.Config{Endpoint: a.endpoint, RoleARN: roleARN(role), WebIdentity: a.token, HTTPClient: a.http, Now: a.now})
		if err != nil {
			a.mu.Unlock()
			return s3Credentials{}, err
		}
		a.providers[role] = p
	}
	a.mu.Unlock()
	c, err := p.Retrieve(ctx)
	if err != nil {
		return s3Credentials{}, err
	}
	return s3Credentials{AccessKey: c.AccessKeyID, SecretKey: c.SecretAccessKey, SessionToken: c.SessionToken}, nil
}

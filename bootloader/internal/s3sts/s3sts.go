// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package s3sts

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Audience is the audience of the projected service-account tokens the
// object store's STS accepts.
const Audience = "sts.rgw.officina"

// MaxDuration is the longest credential lifetime a role may request.
const MaxDuration = time.Hour

// RefreshMargin is how long before their expiry cached credentials are
// replaced.
const RefreshMargin = 5 * time.Minute

// sessionName names the STS sessions of the deployer.
const sessionName = "officina-bootloader"

// Credentials are temporary object store credentials. Formatting them never
// shows the secret key or the session token.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

// Format prints the access key and the expiry only, for every verb.
func (c Credentials) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "{AccessKeyID:%s SecretAccessKey:<redacted> SessionToken:<redacted> Expiration:%s}",
		c.AccessKeyID, c.Expiration.UTC().Format(time.RFC3339))
}

// CredentialSource yields object store credentials.
type CredentialSource interface {
	Retrieve(ctx context.Context) (Credentials, error)
}

// Config configures a Provider.
type Config struct {
	// Endpoint is the STS endpoint of the object store (RGW).
	Endpoint string
	// RoleARN is the role to assume, for example
	// arn:aws:iam:::role/evidence-writer.
	RoleARN string
	// Namespace and ServiceAccount name the account whose projected token is
	// the web identity.
	Namespace      string
	ServiceAccount string
	// Kube creates the TokenRequest.
	Kube kubernetes.Interface
	// WebIdentity, when set, returns the web identity token instead of a
	// projected service-account token: the access token of the deployer's
	// signed-in operator. Namespace, ServiceAccount and Kube are then not
	// used.
	WebIdentity func(context.Context) (string, error)
	// Duration is the requested lifetime; zero or more than MaxDuration
	// means MaxDuration.
	Duration   time.Duration
	HTTPClient *http.Client
	Now        func() time.Time
}

// Provider exchanges a short-lived projected service-account token for
// credentials of a role, and caches them until RefreshMargin before their
// expiry.
type Provider struct {
	cfg    Config
	mu     sync.Mutex
	cached *Credentials
}

// New checks the configuration and returns a provider.
func New(cfg Config) (*Provider, error) {
	var missing []string
	required := map[string]string{"endpoint": cfg.Endpoint, "role": cfg.RoleARN}
	if cfg.WebIdentity == nil {
		required["namespace"], required["service account"] = cfg.Namespace, cfg.ServiceAccount
		if cfg.Kube == nil {
			missing = append(missing, "Kubernetes client")
		}
	}
	for name, v := range required {
		if v == "" {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return nil, fmt.Errorf("object store credentials: missing %s", strings.Join(missing, ", "))
	}
	if cfg.Duration <= 0 || cfg.Duration > MaxDuration {
		cfg.Duration = MaxDuration
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Provider{cfg: cfg}, nil
}

// Retrieve returns cached credentials, or new ones when they expire within
// RefreshMargin.
func (p *Provider) Retrieve(ctx context.Context) (Credentials, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cached != nil && p.cfg.Now().Before(p.cached.Expiration.Add(-RefreshMargin)) {
		return *p.cached, nil
	}
	c, err := p.assume(ctx)
	if err != nil {
		return Credentials{}, err
	}
	p.cached = &c
	return c, nil
}

// webIdentity returns the token to exchange: the configured token
// function's, or a projected service-account token.
func (p *Provider) webIdentity(ctx context.Context, secs int64) (string, error) {
	if p.cfg.WebIdentity != nil {
		tok, err := p.cfg.WebIdentity(ctx)
		if err != nil {
			return "", fmt.Errorf("web identity for %s: %w", p.cfg.RoleARN, err)
		}
		if tok == "" {
			return "", fmt.Errorf("web identity for %s: empty token", p.cfg.RoleARN)
		}
		return tok, nil
	}
	tr, err := p.cfg.Kube.CoreV1().ServiceAccounts(p.cfg.Namespace).CreateToken(ctx, p.cfg.ServiceAccount, &authv1.TokenRequest{
		Spec: authv1.TokenRequestSpec{Audiences: []string{Audience}, ExpirationSeconds: &secs},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("token for %s/%s: %w", p.cfg.Namespace, p.cfg.ServiceAccount, err)
	}
	if tr.Status.Token == "" {
		return "", fmt.Errorf("token for %s/%s: empty token", p.cfg.Namespace, p.cfg.ServiceAccount)
	}
	return tr.Status.Token, nil
}

func (p *Provider) assume(ctx context.Context) (Credentials, error) {
	secs := int64(p.cfg.Duration.Seconds())
	token, err := p.webIdentity(ctx, secs)
	if err != nil {
		return Credentials{}, err
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {p.cfg.RoleARN},
		"RoleSessionName":  {sessionName},
		"WebIdentityToken": {token},
		"DurationSeconds":  {strconv.FormatInt(secs, 10)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.Endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		// The URL error carries no form values, so the token is not in it.
		return Credentials{}, fmt.Errorf("assume role %s: %w", p.cfg.RoleARN, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return Credentials{}, fmt.Errorf("assume role %s: status %d %s", p.cfg.RoleARN, resp.StatusCode, errorCode(body))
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
		return Credentials{}, fmt.Errorf("assume role %s: invalid response", p.cfg.RoleARN)
	}
	c := out.Result.Credentials
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return Credentials{}, fmt.Errorf("assume role %s: no credentials in the response", p.cfg.RoleARN)
	}
	exp, err := time.Parse(time.RFC3339, c.Expiration)
	if err != nil {
		return Credentials{}, fmt.Errorf("assume role %s: invalid expiration", p.cfg.RoleARN)
	}
	return Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken, Expiration: exp}, nil
}

// errorCode returns the S3/STS error code of a response body, without its
// message (which may echo request values).
func errorCode(body []byte) string {
	var e struct {
		Code  string `xml:"Code"`
		Error struct {
			Code string `xml:"Code"`
		} `xml:"Error"`
	}
	if err := xml.Unmarshal(body, &e); err != nil {
		return ""
	}
	if e.Error.Code != "" {
		return e.Error.Code
	}
	return e.Code
}

// ErrUnavailable marks a store that cannot be reached or answers 5xx.
var ErrUnavailable = errors.New("object store unavailable")

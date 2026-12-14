// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/rest"
)

// ErrProviderUnavailable means the identity provider cannot be reached.
var ErrProviderUnavailable = errors.New("the identity provider is not available")

// ErrClusterUnreachable means the cluster cannot be reached, so an alert is
// kept on the state volume instead.
var ErrClusterUnreachable = errors.New("the cluster cannot be reached")

// platformRoles are the eight platform roles, the only groups that count.
var platformRoles = []string{
	"officina-admin", "officina-tenant-admin", "officina-integrator", "officina-developer",
	"officina-sim-engineer", "officina-viewer", "officina-auditor", "officina-ci",
}

// ProviderUnavailableError stops a command on an installed lab whose
// identity provider cannot be reached (exit 9).
type ProviderUnavailableError struct{ Cause error }

func (e *ProviderUnavailableError) Error() string {
	return fmt.Sprintf("the identity provider cannot be reached (%v); run the command again once it is back, "+
		"or with --unverified-identity --operator <name> --reason <text> while it stays down", e.Cause)
}

// ExitCode implements the exit status.
func (e *ProviderUnavailableError) ExitCode() int { return ExitRoleNotSufficient }

// Is lets errors.Is match ErrProviderUnavailable.
func (e *ProviderUnavailableError) Is(target error) bool { return target == ErrProviderUnavailable }

// DeviceFlow signs the operator in with the OAuth 2.0 device authorization
// grant of a public client.
type DeviceFlow struct {
	// Issuer is the realm URL, https://keycloak.<zone>/realms/officina.
	Issuer   string
	ClientID string
	HTTP     *http.Client
	// Prompt receives the verification URL and the code.
	Prompt io.Writer
	// TokenDir is the run's in-memory directory, the only place the token
	// is written.
	TokenDir string
	// PollInterval overrides the interval the provider asks for.
	PollInterval time.Duration
	// Now is the clock of the sign-in's deadline; nil is time.Now.
	Now func() time.Time
}

func (d *DeviceFlow) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// printPrompt writes the device prompt so that it stands out in a container
// log: every line names the deployer, and it says what to open, which code
// to enter, with which role, and until when the deployer waits.
func printPrompt(w io.Writer, uri, complete, code string, wait time.Duration, deadline time.Time) {
	lines := []string{
		"==== operator sign-in required ====",
		fmt.Sprintf("To sign in, open %s and enter the code %s", uri, code),
	}
	if complete != "" {
		lines = append(lines, "or open "+complete+" (the code is filled in)")
	}
	lines = append(lines,
		"sign in with an account that has officina-admin (officina-auditor for the read-only commands)",
		fmt.Sprintf("the deployer waits %d minutes for the sign-in, until %s, then stops with exit status 9",
			int(wait.Round(time.Minute)/time.Minute), deadline.UTC().Format(time.RFC3339)),
		"====")
	for _, l := range lines {
		_, _ = fmt.Fprintf(w, "officina-bootloader: %s\n", l)
	}
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Error        string `json:"error"`
}

func (d *DeviceFlow) client() *http.Client {
	if d.HTTP != nil {
		return d.HTTP
	}
	return http.DefaultClient
}

func (d *DeviceFlow) post(ctx context.Context, path string, form url.Values, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(d.Issuer, "/")+path, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := d.client().Do(req)
	if err != nil {
		return 0, &ProviderUnavailableError{Cause: err}
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 500 {
		return resp.StatusCode, &ProviderUnavailableError{Cause: fmt.Errorf("status %d", resp.StatusCode)}
	}
	if out != nil && len(data) > 0 {
		_ = json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

// SignIn runs the device flow: it prints the verification URL and code,
// waits for the operator's confirmation and keeps the token in TokenDir.
func (d *DeviceFlow) SignIn(ctx context.Context) (*Session, error) {
	var auth struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		Interval                int    `json:"interval"`
		ExpiresIn               int    `json:"expires_in"`
	}
	status, err := d.post(ctx, "/protocol/openid-connect/auth/device", url.Values{"client_id": {d.ClientID}}, &auth)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK || auth.DeviceCode == "" {
		return nil, &ProviderUnavailableError{Cause: fmt.Errorf("device authorization refused with status %d", status)}
	}
	wait := time.Duration(max(auth.ExpiresIn, 60)) * time.Second
	deadline := d.now().Add(wait)
	if d.Prompt != nil {
		printPrompt(d.Prompt, auth.VerificationURI, auth.VerificationURIComplete, auth.UserCode, wait, deadline)
	}
	interval := d.PollInterval
	if interval == 0 {
		interval = time.Duration(auth.Interval) * time.Second
	}
	if interval == 0 {
		interval = 5 * time.Second
	}
	for {
		var tok tokenResponse
		status, err := d.post(ctx, "/protocol/openid-connect/token", url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {auth.DeviceCode}, "client_id": {d.ClientID},
		}, &tok)
		if err != nil {
			return nil, err
		}
		switch {
		case status == http.StatusOK && tok.AccessToken != "":
			return newSession(d, tok)
		case tok.Error == "authorization_pending":
		case tok.Error == "slow_down":
			interval += 5 * time.Second
		default:
			return nil, fmt.Errorf("sign-in refused by the identity provider: %s", orStatus(tok.Error, status))
		}
		if d.now().After(deadline) {
			return nil, errors.New("the sign-in was not confirmed in time")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

func orStatus(e string, status int) string {
	if e != "" {
		return e
	}
	return fmt.Sprintf("status %d", status)
}

// Session is a signed-in operator. The token lives only in the run's
// directory and is refreshed during the run.
type Session struct {
	flow     *DeviceFlow
	mu       sync.Mutex
	access   string
	refresh  string
	obtained time.Time
	lifetime time.Duration
	username string
	roles    []string
	file     string
}

func newSession(d *DeviceFlow, tok tokenResponse) (*Session, error) {
	s := &Session{flow: d, file: filepath.Join(d.TokenDir, "token")}
	if err := s.set(tok); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Session) set(tok tokenResponse) error {
	claims, err := tokenClaims(tok.AccessToken)
	if err != nil {
		return err
	}
	s.access, s.refresh = tok.AccessToken, tok.RefreshToken
	s.obtained, s.lifetime = time.Now(), time.Duration(tok.ExpiresIn)*time.Second
	s.username = claims.Username
	s.roles = nil
	for _, g := range claims.Groups {
		g = strings.TrimPrefix(g, "/")
		if slices.Contains(platformRoles, g) && !slices.Contains(s.roles, g) {
			s.roles = append(s.roles, g)
		}
	}
	if s.flow.TokenDir == "" {
		return nil
	}
	if err := os.MkdirAll(s.flow.TokenDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(s.file, []byte(s.access), 0o600)
}

type claims struct {
	Username string   `json:"preferred_username"`
	Groups   []string `json:"groups"`
}

// tokenClaims reads the claims of a token received directly from the
// provider over TLS; the API server verifies its signature.
func tokenClaims(token string) (claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims{}, errors.New("the access token is not a JWT")
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims{}, errors.New("the access token's claims cannot be read")
	}
	var c claims
	if err := json.Unmarshal(data, &c); err != nil || c.Username == "" {
		return claims{}, errors.New("the access token names no user")
	}
	return c, nil
}

// Username is the verified user name.
func (s *Session) Username() string { return s.username }

// Roles are the platform roles of the token's groups claim.
func (s *Session) Roles() []string { return slices.Clone(s.roles) }

// TokenFile is the file that holds the token during the run.
func (s *Session) TokenFile() string { return s.file }

// AccessToken returns a valid access token, refreshing it near its end.
func (s *Session) AccessToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	margin := min(30*time.Second, s.lifetime/10)
	if time.Since(s.obtained) < s.lifetime-margin {
		return s.access, nil
	}
	var tok tokenResponse
	status, err := s.flow.post(ctx, "/protocol/openid-connect/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {s.refresh}, "client_id": {s.flow.ClientID},
	}, &tok)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK || tok.AccessToken == "" {
		return "", fmt.Errorf("token refresh refused: %s", orStatus(tok.Error, status))
	}
	if err := s.set(tok); err != nil {
		return "", err
	}
	return s.access, nil
}

// Close removes the token from the run's directory.
func (s *Session) Close() error {
	if s.flow.TokenDir == "" {
		return nil
	}
	err := os.Remove(s.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// VerifiedOperator is the operator of a signed-in run; the declared name of
// --operator is ignored once the operator is verified.
func VerifiedOperator(s *Session, _ string) Operator {
	return Operator{Username: s.Username(), Verified: true, Roles: s.Roles()}
}

// bearer adds the session's current access token to every request.
type bearer struct {
	s    *Session
	next http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	tok, err := b.s.AccessToken(r.Context())
	if err != nil {
		return nil, err
	}
	r2 := r.Clone(r.Context())
	r2.Header.Set("Authorization", "Bearer "+tok)
	return b.next.RoundTrip(r2)
}

// TokenRESTConfig is the cluster credential of a verified run: the
// operator's access token, accepted by the API server's JWT authenticator
// and refreshed with the session.
func TokenRESTConfig(s *Session, host string, caPEM []byte) *rest.Config {
	return &rest.Config{
		Host:            host,
		TLSClientConfig: rest.TLSClientConfig{CAData: caPEM},
		WrapTransport:   func(rt http.RoundTripper) http.RoundTripper { return bearer{s: s, next: rt} },
	}
}

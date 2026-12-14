// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// The conformance runner's own credentials, present only on labs with
// conformance.enabled: the identity-provider client that manages the smoke
// users, and the service account whose token logs in to the secret store's
// metadata-only role.
const (
	ConformanceNamespace      = "officina-conformance"
	ConformanceKeycloakSecret = "officina-conformance-keycloak"
	ConformanceAccount        = "officina-conformance"
	ConformanceBaoRole        = "officina-conformance"
	ConformanceBaoAudience    = "openbao"
	// SmokeUserPrefix starts the name of every user the runner may manage.
	SmokeUserPrefix = "smoke-"
	// SmokeGroup holds every smoke user; the runner's client manages only
	// its members.
	SmokeGroup = "smoke"
	smokeRealm = "officina"
)

// ErrNeedsConformance marks a credential that exists only on labs with
// conformance.enabled.
var ErrNeedsConformance = errors.New("needs conformance.enabled (the runner's credentials exist only on test labs)")

// KeycloakEndpoint returns the lab's identity provider endpoint.
func KeycloakEndpoint(env *checks.Env) string {
	if env.Keycloak.URL != "" {
		return strings.TrimSuffix(env.Keycloak.URL, "/")
	}
	if env.Lab.DNSZone != "" {
		return "https://keycloak." + env.Lab.DNSZone
	}
	return ""
}

// OpenBaoEndpoint returns the lab's secret store endpoint.
func OpenBaoEndpoint(env *checks.Env) string {
	if env.OpenBao.URL != "" {
		return strings.TrimSuffix(env.OpenBao.URL, "/")
	}
	if env.Lab.DNSZone != "" {
		return "https://bao." + env.Lab.DNSZone
	}
	return ""
}

// SmokeAdmin manages the smoke users of realm officina with the runner's
// client credentials. It refuses every name without the prefix smoke-
// before any request.
type SmokeAdmin struct {
	base  string
	token string
	http  *http.Client
	// clientID and clientSecret sign the smoke users in (password grant).
	clientID, clientSecret string
}

// NewSmokeAdmin reads the client credentials from the conformance namespace
// and gets a client-credentials token. The credentials are kept in memory
// only.
func NewSmokeAdmin(ctx context.Context, env *checks.Env, k *Kube) (*SmokeAdmin, error) {
	sec, err := k.Core.CoreV1().Secrets(ConformanceNamespace).Get(ctx, ConformanceKeycloakSecret, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("secret %s/%s: %w", ConformanceNamespace, ConformanceKeycloakSecret, ErrNeedsConformance)
	}
	if err != nil {
		return nil, fmt.Errorf("read Secret %s/%s: %w", ConformanceNamespace, ConformanceKeycloakSecret, err)
	}
	id, secret := string(sec.Data["clientId"]), string(sec.Data["clientSecret"])
	if id == "" || secret == "" {
		return nil, fmt.Errorf("secret %s/%s holds no client credentials", ConformanceNamespace, ConformanceKeycloakSecret)
	}
	base := KeycloakEndpoint(env)
	if base == "" {
		return nil, checks.Unreachable("identity provider", errors.New("no identity provider endpoint for this run"))
	}
	hc := env.HTTPClient()
	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/realms/"+smokeRealm+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := doJSON(hc, req, &tok); err != nil {
		return nil, fmt.Errorf("client-credentials token of %s: %w", id, err)
	}
	if tok.AccessToken == "" {
		return nil, fmt.Errorf("client-credentials token of %s: empty token", id)
	}
	return &SmokeAdmin{base: base, token: tok.AccessToken, http: hc, clientID: id, clientSecret: secret}, nil
}

// CheckSmokeName refuses a user name without the smoke prefix.
func CheckSmokeName(name string) error {
	if !strings.HasPrefix(name, SmokeUserPrefix) || len(name) == len(SmokeUserPrefix) {
		return fmt.Errorf("refused: the runner manages only users named %s…, not %q", SmokeUserPrefix, name)
	}
	return nil
}

// answer is the status and location of an admin API response; its body is
// already read and closed.
type answer struct {
	status   int
	location string
}

func (a *SmokeAdmin) request(ctx context.Context, method, p string, body any, out any) (answer, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return answer{}, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+"/admin/realms/"+smokeRealm+p, rd)
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	ans := answer{status: resp.StatusCode, location: resp.Header.Get("Location")}
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		return ans, fmt.Errorf("%s %s: status %d", method, p, resp.StatusCode)
	}
	if out != nil && resp.StatusCode < 300 {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return ans, fmt.Errorf("%s %s: %w", method, p, err)
		}
	}
	return ans, nil
}

// SmokeUsersSecret holds the stable smoke users' passwords, one key per user
// name; the handshake's sso job writes it on test labs.
const SmokeUsersSecret = "officina-conformance-smoke-users" //nolint:gosec // a Secret name

// SmokeCredentials reads the stable smoke users' names and passwords from
// the conformance namespace. They are kept in memory only.
func SmokeCredentials(ctx context.Context, k *Kube) (map[string]string, error) {
	sec, err := k.Core.CoreV1().Secrets(ConformanceNamespace).Get(ctx, SmokeUsersSecret, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("secret %s/%s: %w", ConformanceNamespace, SmokeUsersSecret, ErrNeedsConformance)
	}
	if err != nil {
		return nil, fmt.Errorf("read Secret %s/%s: %w", ConformanceNamespace, SmokeUsersSecret, err)
	}
	out := make(map[string]string, len(sec.Data))
	for name, pw := range sec.Data {
		out[name] = string(pw)
	}
	return out, nil
}

// Token signs in as a smoke user through the runner's client with the
// password grant and returns the user's access token, kept in memory only.
// A refused sign-in names the user and the status, never the password.
func (a *SmokeAdmin) Token(ctx context.Context, username, password string) (string, error) {
	if err := CheckSmokeName(username); err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"password"}, "username": {username}, "password": {password}, "scope": {"openid"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/realms/"+smokeRealm+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(url.QueryEscape(a.clientID), url.QueryEscape(a.clientSecret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := doJSON(a.http, req, &tok); err != nil {
		return "", fmt.Errorf("sign in as %s: %w", username, err)
	}
	return tok.AccessToken, nil
}

// SignIn signs in as a smoke user through the runner's client with the
// password grant and returns the realm roles of the user's access token,
// sorted. The token comes straight from the identity provider over TLS and
// is not used for anything else, so its signature is not checked. A refused
// sign-in names the user and the status, never the password.
func (a *SmokeAdmin) SignIn(ctx context.Context, username, password string) ([]string, error) {
	tok, err := a.Token(ctx, username, password)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("sign in as %s: the access token is not a JWT", username)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("sign in as %s: token claims: %w", username, err)
	}
	var claims struct {
		RealmAccess struct {
			Roles []string `json:"roles"`
		} `json:"realm_access"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("sign in as %s: token claims: %w", username, err)
	}
	roles := slices.Clone(claims.RealmAccess.Roles)
	sort.Strings(roles)
	return roles, nil
}

func (a *SmokeAdmin) userID(ctx context.Context, name string) (string, error) {
	var users []struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	}
	if _, err := a.request(ctx, http.MethodGet, "/users?exact=true&username="+url.QueryEscape(name), nil, &users); err != nil {
		return "", err
	}
	for _, u := range users {
		if u.Username == name {
			return u.ID, nil
		}
	}
	return "", nil
}

// DeleteUser deletes a smoke user; a user that is gone is not an error.
func (a *SmokeAdmin) DeleteUser(ctx context.Context, name string) error {
	if err := CheckSmokeName(name); err != nil {
		return err
	}
	id, err := a.userID(ctx, name)
	if err != nil || id == "" {
		return err
	}
	_, err = a.request(ctx, http.MethodDelete, "/users/"+url.PathEscape(id), nil, nil)
	return err
}

// Users lists the smoke users of the realm (for the hygiene step).
func (a *SmokeAdmin) Users(ctx context.Context) ([]string, error) {
	var users []struct {
		Username string `json:"username"`
	}
	if _, err := a.request(ctx, http.MethodGet, "/users?max=1000&search="+url.QueryEscape(SmokeUserPrefix), nil, &users); err != nil {
		return nil, err
	}
	var out []string
	for _, u := range users {
		if strings.HasPrefix(u.Username, SmokeUserPrefix) {
			out = append(out, u.Username)
		}
	}
	sort.Strings(out)
	return out, nil
}

// rotatedSecretExpiry is the client attribute in which the identity
// provider's secret rotation keeps when the previous secret stops being
// valid, in seconds since the epoch.
const rotatedSecretExpiry = "client.secret.rotated.expiration.time"

// RotatedSecretExpiry returns when the previous secret of a client of realm
// officina stops being valid, zero when no previous secret is valid. It reads
// the client's attributes only (view on clients), never a secret endpoint;
// nothing else of the attributes is kept.
func (a *SmokeAdmin) RotatedSecretExpiry(ctx context.Context, clientID string) (time.Time, error) {
	var clients []struct {
		ClientID   string            `json:"clientId"`
		Attributes map[string]string `json:"attributes"`
	}
	if _, err := a.request(ctx, http.MethodGet, "/clients?clientId="+url.QueryEscape(clientID), nil, &clients); err != nil {
		return time.Time{}, err
	}
	for _, c := range clients {
		if c.ClientID != clientID {
			continue
		}
		v := c.Attributes[rotatedSecretExpiry]
		if v == "" {
			return time.Time{}, nil
		}
		secs, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("client %s: %s is not a time", clientID, rotatedSecretExpiry)
		}
		return time.Unix(secs, 0).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("client %s not found in realm %s", clientID, smokeRealm)
}

// SecretMetadata reads the secret store's KV metadata of the platform tree
// with the runner's metadata-only role; it never reads a value.
type SecretMetadata struct {
	base  string
	token string
	http  *http.Client
}

// NewSecretMetadata logs in to the secret store with a 10-minute projected
// token of the conformance service account.
func NewSecretMetadata(ctx context.Context, env *checks.Env, k *Kube) (*SecretMetadata, error) {
	base := OpenBaoEndpoint(env)
	if base == "" {
		return nil, checks.Unreachable("secret store", errors.New("no secret store endpoint for this run"))
	}
	jwt, err := ServiceAccountToken(ctx, k, Account{Namespace: ConformanceNamespace, Name: ConformanceAccount}, ConformanceBaoAudience, 10*time.Minute)
	if err != nil {
		if apierrors.IsNotFound(errors.Unwrap(err)) || apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("service account %s/%s: %w", ConformanceNamespace, ConformanceAccount, ErrNeedsConformance)
		}
		return nil, err
	}
	hc := env.HTTPClient()
	body, _ := json.Marshal(map[string]string{"role": ConformanceBaoRole, "jwt": jwt})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/auth/kubernetes/login", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	var login struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := doJSON(hc, req, &login); err != nil {
		return nil, fmt.Errorf("secret store login with role %s: %w", ConformanceBaoRole, err)
	}
	if login.Auth.ClientToken == "" {
		return nil, fmt.Errorf("secret store login with role %s: no token", ConformanceBaoRole)
	}
	return &SecretMetadata{base: base, token: login.Auth.ClientToken, http: hc}, nil
}

const kvRoot = "kv/officina/"

func (m *SecretMetadata) get(ctx context.Context, method, rel string, out any) (int, error) {
	u := m.base + "/v1/kv/metadata/" + rel
	if method == "LIST" {
		// The lab gateway refuses the LIST method; the secret store takes
		// a GET with list=true as the same request.
		method, u = http.MethodGet, u+"?list=true"
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("X-Vault-Token", m.token)
	resp, err := m.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, nil
	}
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s kv/metadata/%s: status %d", method, rel, resp.StatusCode)
	}
	return resp.StatusCode, json.NewDecoder(resp.Body).Decode(out)
}

// RotatedAt returns custom_metadata.rotatedAt of an entry under
// kv/officina/; ok is false when the entry or the field is missing.
func (m *SecretMetadata) RotatedAt(ctx context.Context, p string) (time.Time, bool, error) {
	rel, ok := strings.CutPrefix(p, "kv/")
	if !ok || !strings.HasPrefix(p, kvRoot) {
		return time.Time{}, false, fmt.Errorf("refused: %s is not under %s", p, kvRoot)
	}
	var r struct {
		Data struct {
			CustomMetadata map[string]string `json:"custom_metadata"`
		} `json:"data"`
	}
	status, err := m.get(ctx, http.MethodGet, rel, &r)
	if err != nil || status == http.StatusNotFound {
		return time.Time{}, false, err
	}
	v := r.Data.CustomMetadata["rotatedAt"]
	if v == "" {
		return time.Time{}, false, nil
	}
	at, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("%s: rotatedAt %q: %w", p, v, err)
	}
	return at, true, nil
}

// Paths lists every entry under kv/officina/, recursively.
func (m *SecretMetadata) Paths(ctx context.Context) ([]string, error) {
	var out []string
	var walk func(dir string) error
	walk = func(dir string) error {
		var r struct {
			Data struct {
				Keys []string `json:"keys"`
			} `json:"data"`
		}
		status, err := m.get(ctx, "LIST", strings.TrimPrefix(dir, "kv/"), &r)
		if err != nil || status == http.StatusNotFound {
			return err
		}
		for _, k := range r.Data.Keys {
			if strings.HasSuffix(k, "/") {
				if err := walk(dir + k); err != nil {
					return err
				}
				continue
			}
			out = append(out, dir+k)
		}
		return nil
	}
	if err := walk(kvRoot); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func doJSON(hc *http.Client, req *http.Request, out any) error {
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("status %d%s", resp.StatusCode, oauthError(resp.Body))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// oauthError returns ": <error> (<error_description>)" from an OAuth error
// response (RFC 6749, section 5.2), or "". These two fields name the reason
// of a refusal and hold no secret; nothing else of the body is kept. The
// body read is bounded and each field is cut to 200 characters.
func oauthError(body io.Reader) string {
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if json.NewDecoder(io.LimitReader(body, 4096)).Decode(&e) != nil || e.Error == "" {
		return ""
	}
	cut := func(s string) string {
		s = strings.Join(strings.Fields(s), " ")
		if len(s) > 200 {
			s = s[:200]
		}
		return s
	}
	if e.Description == "" {
		return ": " + cut(e.Error)
	}
	return ": " + cut(e.Error) + " (" + cut(e.Description) + ")"
}

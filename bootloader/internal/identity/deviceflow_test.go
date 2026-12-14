// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/rest"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
)

// fakeKeycloak serves the device authorization flow of realm officina:
// the device endpoint, then the token endpoint (pending once, then a token),
// and refresh grants. Tokens are JWTs whose claims the deployer reads.
type fakeKeycloak struct {
	srv          *httptest.Server
	mu           sync.Mutex
	username     string
	groups       []string
	lifetime     time.Duration
	pending      int
	deviceStatus int    // non-zero: the device endpoint answers with this status
	deviceError  string // OAuth error of the device endpoint, e.g. unauthorized_client
	deviceCalls  int
	refreshes    int
	issued       []string
	clients      []string
}

func newFakeKeycloak(t *testing.T, username string, groups ...string) *fakeKeycloak {
	t.Helper()
	k := &fakeKeycloak{username: username, groups: groups, lifetime: 5 * time.Minute, pending: 1}
	k.srv = httptest.NewServer(http.HandlerFunc(k.serve))
	t.Cleanup(k.srv.Close)
	return k
}

func (k *fakeKeycloak) issuer() string { return k.srv.URL + "/realms/officina" }

func (k *fakeKeycloak) token() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	enc := base64.RawURLEncoding
	claims, _ := json.Marshal(map[string]any{
		"preferred_username": k.username, "groups": k.groups, "azp": "officina-bootloader",
		"aud": []string{"kubernetes"}, "exp": time.Now().Add(k.lifetime).Unix(), "jti": fmt.Sprint(len(k.issued)),
	})
	tok := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims) + "." + enc.EncodeToString([]byte(fmt.Sprintf("signature-%d", len(k.issued))))
	k.issued = append(k.issued, tok)
	return tok
}

func (k *fakeKeycloak) serve(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	k.mu.Lock()
	k.clients = append(k.clients, r.PostForm.Get("client_id"))
	k.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/realms/officina/protocol/openid-connect/auth/device":
		k.mu.Lock()
		k.deviceCalls++
		status, oauthErr := k.deviceStatus, k.deviceError
		k.mu.Unlock()
		if oauthErr != "" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": oauthErr})
			return
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code": "device-code-1", "user_code": "WDJB-MJHT",
			"verification_uri": k.srv.URL + "/realms/officina/device", "verification_uri_complete": k.srv.URL + "/realms/officina/device?user_code=WDJB-MJHT",
			"expires_in": 600, "interval": 0,
		})
	case "/realms/officina/protocol/openid-connect/token":
		switch r.PostForm.Get("grant_type") {
		case "urn:ietf:params:oauth:grant-type:device_code":
			k.mu.Lock()
			pending := k.pending > 0
			if pending {
				k.pending--
			}
			k.mu.Unlock()
			if pending {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
				return
			}
		case "refresh_token":
			k.mu.Lock()
			k.refreshes++
			k.mu.Unlock()
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": k.token(), "refresh_token": "refresh-token-value", "token_type": "Bearer",
			"expires_in": int(k.lifetime.Seconds()),
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func flow(k *fakeKeycloak, prompt *bytes.Buffer, dir string) *identity.DeviceFlow {
	return &identity.DeviceFlow{
		Issuer: k.issuer(), ClientID: "officina-bootloader", HTTP: k.srv.Client(),
		Prompt: prompt, TokenDir: dir, PollInterval: time.Millisecond,
	}
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func TestDeviceFlowPrintsTheVerificationURLAndCode(t *testing.T) {
	k := newFakeKeycloak(t, "alice", "officina-admin")
	var prompt bytes.Buffer
	s, err := flow(k, &prompt, t.TempDir()).SignIn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if !strings.Contains(prompt.String(), k.srv.URL+"/realms/officina/device") || !strings.Contains(prompt.String(), "WDJB-MJHT") {
		t.Errorf("prompt %q lacks the verification URL or the code", prompt.String())
	}
	for _, c := range k.clients {
		if c != "officina-bootloader" {
			t.Errorf("request for client %q", c)
		}
	}
	if s.Username() != "alice" || len(s.Roles()) != 1 || s.Roles()[0] != "officina-admin" {
		t.Errorf("session %s %v", s.Username(), s.Roles())
	}
}

// The prompt stands out in a container log that only collects standard
// error: each line names the deployer, it gives the URL with and without the
// code, the role to sign in with and how long the deployer waits.
func TestDevicePromptIsVisibleInALog(t *testing.T) {
	k := newFakeKeycloak(t, "alice", "officina-admin")
	var prompt bytes.Buffer
	f := flow(k, &prompt, t.TempDir())
	f.Now = func() time.Time { return time.Date(2026, 11, 25, 20, 0, 0, 0, time.UTC) }
	s, err := f.SignIn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	out := prompt.String()
	for _, want := range []string{
		"sign-in required",
		"To sign in, open " + k.srv.URL + "/realms/officina/device and enter the code WDJB-MJHT",
		k.srv.URL + "/realms/officina/device?user_code=WDJB-MJHT",
		"officina-admin",
		"waits 10 minutes",
		"until 2026-11-25T20:10:00Z",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("prompt lacks %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(line, "officina-bootloader: ") {
			t.Errorf("prompt line %q does not name the deployer", line)
		}
	}
}

// The token lives only in the run's directory and is refreshed during the run.
func TestTokenKeptInTheRunDirectoryAndRefreshed(t *testing.T) {
	k := newFakeKeycloak(t, "alice", "officina-admin")
	k.lifetime = time.Second
	dir := t.TempDir()
	var prompt bytes.Buffer
	s, err := flow(k, &prompt, dir).SignIn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f := files(t, dir)
	if len(f) != 1 || f[0] != s.TokenFile() {
		t.Fatalf("files in the run directory %v, want only the token file", f)
	}
	if fi, _ := os.Stat(s.TokenFile()); fi.Mode().Perm() != 0o600 {
		t.Errorf("token file mode %v", fi.Mode().Perm())
	}
	first, _ := s.AccessToken(context.Background())
	time.Sleep(1100 * time.Millisecond)
	second, err := s.AccessToken(context.Background())
	if err != nil || second == first || k.refreshes != 1 {
		t.Errorf("token not refreshed after expiry: refreshes %d, err %v", k.refreshes, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if f := files(t, dir); len(f) != 0 {
		t.Errorf("files left after the run: %v", f)
	}
	if strings.Contains(prompt.String(), first) {
		t.Error("the token was printed on the prompt")
	}
}

// --operator is ignored once the operator is verified.
func TestVerifiedOperatorIgnoresTheDeclaredName(t *testing.T) {
	k := newFakeKeycloak(t, "alice", "officina-admin")
	var prompt bytes.Buffer
	s, err := flow(k, &prompt, t.TempDir()).SignIn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	op := identity.VerifiedOperator(s, "mallory")
	if op.Username != "alice" || !op.Verified || op.DeclaredName != "" {
		t.Errorf("operator %+v, want the verified username only", op)
	}
}

// With the identity provider unreachable, a command exits 9.
func TestUnreachableProviderExits9(t *testing.T) {
	k := newFakeKeycloak(t, "alice", "officina-admin")
	f := flow(k, &bytes.Buffer{}, t.TempDir())
	k.srv.Close()
	_, err := f.SignIn(context.Background())
	var ex interface{ ExitCode() int }
	if !errors.As(err, &ex) || ex.ExitCode() != 9 || !strings.Contains(err.Error(), "--unverified-identity") {
		t.Fatalf("error %v, want exit 9 naming --unverified-identity", err)
	}
	if !errors.Is(err, identity.ErrProviderUnavailable) {
		t.Errorf("error %v is not ErrProviderUnavailable", err)
	}
}

// The cluster credential of a verified run is the access token, sent to the
// API server's JWT authenticator and refreshed with the session.
func TestKubernetesCredentialIsTheAccessToken(t *testing.T) {
	k := newFakeKeycloak(t, "alice", "officina-admin")
	k.lifetime = time.Second
	var seen []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{}`))
	}))
	defer api.Close()
	s, err := flow(k, &bytes.Buffer{}, t.TempDir()).SignIn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	cfg := identity.TokenRESTConfig(s, api.URL, nil)
	if cfg.CertData != nil || cfg.KeyData != nil || cfg.Username != "" {
		t.Error("the verified credential carries a client certificate or basic authentication")
	}
	client, err := rest.HTTPClientFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	get := func() {
		resp, err := client.Get(api.URL + "/api")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	get()
	time.Sleep(1100 * time.Millisecond)
	get()
	if len(seen) != 2 || seen[0] != "Bearer "+k.issued[0] || seen[1] == seen[0] || !strings.HasPrefix(seen[1], "Bearer ") {
		t.Errorf("authorization headers %v, want the current access token each time", seen)
	}
}
